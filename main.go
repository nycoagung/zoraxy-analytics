// Zoraxy Traffic Analytics: a Zoraxy plugin that records every request the
// reverse proxy handles and shows it as a realtime and historical dashboard.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	version     = "2.3.0"
	pluginID    = "local.zoraxy.trafficanalytics"
	projectURL  = "https://github.com/nycoagung/zoraxy-analytics"
	sniffPath   = "/d_sniff"
	ingressPath = "/d_capture"

	pollLines  = 20000 // log lines read between two checkpoints
	sweepEvery = 15 * time.Second
)

// verPart returns one number of the version, so it is written in one place.
func verPart(i int) int {
	n, _ := strconv.Atoi(strings.Split(version, ".")[i])
	return n
}

func logf(format string, a ...any) { fmt.Printf("[analytics] "+format+"\n", a...) }

type App struct {
	cfg           Config // of the start; Pipeline.config has those in force
	dir           string // where config.json is
	geo           *GeoDB
	city          *CityDB
	store         *Store
	pipe          *Pipeline
	tail          *Tailer
	started       time.Time
	zoraxyVersion string
	port          int // this server's own port

	mu         sync.Mutex // guards tail and catchingUp
	catchingUp bool

	saving sync.Mutex // one at a time changes config.json
}

// pluginSpec is what the plugin tells Zoraxy about itself. index.json, which
// the plugin store reads, says the same; a test keeps the two in step.
func pluginSpec() *introSpect {
	return &introSpect{
		ID: pluginID, Name: "Traffic Analytics", Author: "nycoagung", URL: projectURL,
		Description:  "Realtime and historical view of every request that reaches Zoraxy: host, client IP, country, device, path, status, referrer, ports and more. Bans addresses that probe your sites for weaknesses.",
		Type:         0,
		VersionMajor: verPart(0), VersionMinor: verPart(1), VersionPatch: verPart(2),
		DynamicCaptureSniff: sniffPath, DynamicCaptureIngress: ingressPath, UIPath: uiPath,
	}
}

func main() {
	rt, err := handshake(pluginSpec())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	if wd, err := os.Getwd(); err == nil { // Zoraxy starts the plugin in its own folder
		dir = wd
	}
	cfg := loadConfig(dir)
	store, err := NewStore(cfg.DataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open data folder:", err)
		os.Exit(1)
	}
	app := &App{cfg: cfg, dir: dir, geo: &GeoDB{}, store: store, started: time.Now(), zoraxyVersion: rt.RuntimeConst.ZoraxyVersion, port: rt.Port}
	app.geo.Load(dir)         // about a second; done before the backfill so old lines get a country too
	app.city = NewCityDB(dir) // opens a database already on disk, so backfilled lines get a city too
	app.pipe = NewPipeline(cfg, app.geo, app.city, store)
	app.pipe.bans.Open(app.zoraxyVersion)
	app.tail = NewTailer(cfg, app.pipe.OnLogLine)
	app.tail.minT = app.oldest

	srv := &http.Server{
		Addr: "127.0.0.1:" + strconv.Itoa(rt.Port), Handler: app.routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 90 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	loopDone := make(chan struct{})
	go func() { app.loop(ctx); close(loopDone) }()
	go store.Maintain(ctx)
	go app.city.Run(ctx, app.wantsCity)
	served := make(chan struct{})
	go func() {
		defer close(served)
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			srv.Close() // a view or an export still running: its connection goes
		}
	}()
	logf("version %s listening on %s, log folder %s, data folder %s", version, srv.Addr, cfg.LogDir, cfg.DataDir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Nothing may be stored after the last checkpoint. ListenAndServe returns
	// as soon as the shutdown begins, while a call from Zoraxy may still be
	// on its way into the pipeline: wait for those, and for the log reader.
	<-served
	<-loopDone
	app.pipe.SweepHalves(time.Now(), true)
	app.pipe.SweepUnlogged()
	app.checkpoint()
	app.pipe.bans.Save(true)
	store.Close()
}

// checkpoint writes buffered events to disk and then records the log position,
// in that order, so a crash of the plugin can repeat a few lines but never
// lose them. While the disk refuses writes the position is not recorded, so a
// restart reads those lines again.
func (a *App) checkpoint() {
	if a.store.Flush() != nil {
		return
	}
	a.mu.Lock()
	a.tail.SaveState()
	a.mu.Unlock()
}

// prune deletes the requests that are too old. With a config.json that cannot
// be read it is not known how many days the owner wants to keep.
func (a *App) prune(now time.Time) {
	if a.cfg.Err == "" {
		a.store.Prune(a.pipe.config().RetentionDays, now)
	}
}

// oldest is the time from which old log lines are taken in. The page may change
// it while they are being read.
func (a *App) oldest() int64 {
	return time.Now().AddDate(0, 0, -a.pipe.config().RetentionDays).UnixMilli()
}

// wantsCity: whoever switched the download off in a config.json that cannot be
// read should not get it.
func (a *App) wantsCity() bool { return a.cfg.Err == "" && a.pipe.config().CityUpdate }

func (a *App) loop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	a.prune(time.Now())
	lastSweep, lastPrune := time.Now(), time.Now()
	for {
		// With a config.json that cannot be used nothing is read, so the
		// position in the log stays and the lines are there once it is fixed.
		for more := a.cfg.Err == ""; more && ctx.Err() == nil; {
			a.mu.Lock()
			more = a.tail.Poll(pollLines)
			a.catchingUp = more
			a.mu.Unlock()
			a.pipe.SweepHalves(time.Now(), false)
			a.checkpoint()
		}
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			a.pipe.bans.Save(false)
			if now.Sub(lastSweep) > sweepEvery {
				a.pipe.Sweep(now)
				a.pipe.bans.sweep(now.UnixMilli())
				lastSweep = now
			}
			if now.Sub(lastPrune) > time.Hour {
				a.prune(now)
				lastPrune = now
			}
		}
	}
}
