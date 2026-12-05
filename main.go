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
	"sync"
	"syscall"
	"time"
)

const (
	version     = "1.3.1"
	pluginID    = "local.zoraxy.trafficanalytics"
	sniffPath   = "/d_sniff"
	ingressPath = "/d_capture"
)

func logf(format string, a ...any) { fmt.Printf("[analytics] "+format+"\n", a...) }

type App struct {
	cfg           Config
	geo           *GeoDB
	city          *CityDB
	store         *Store
	pipe          *Pipeline
	tail          *Tailer
	started       time.Time
	zoraxyVersion string

	mu         sync.Mutex // guards tail and catchingUp
	catchingUp bool
}

func main() {
	spec := &introSpect{
		ID: pluginID, Name: "Traffic Analytics", Author: "nycoagung",
		Description:  "Realtime and historical view of every request that reaches Zoraxy: host, client IP, country, device, path, status, referrer, ports and more.",
		Type:         0,
		VersionMajor: 1, VersionMinor: 3, VersionPatch: 1,
		DynamicCaptureSniff: sniffPath, DynamicCaptureIngress: ingressPath, UIPath: uiPath,
	}
	rt, err := handshake(spec)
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
	app := &App{cfg: cfg, geo: &GeoDB{}, store: store, started: time.Now(), zoraxyVersion: rt.RuntimeConst.ZoraxyVersion}
	app.geo.Load(dir)         // about a second; done before the backfill so old lines get a country too
	app.city = NewCityDB(dir) // opens a database already on disk, so backfilled lines get a city too
	app.pipe = NewPipeline(cfg, app.geo, store)
	app.pipe.city = app.city
	app.tail = NewTailer(cfg, app.pipe.OnLogLine)

	srv := &http.Server{
		Addr: "127.0.0.1:" + strconv.Itoa(rt.Port), Handler: app.routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 90 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go app.loop(ctx)
	if cfg.CityUpdate {
		go app.city.Run(ctx)
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	logf("version %s listening on %s, log folder %s, data folder %s", version, srv.Addr, cfg.LogDir, cfg.DataDir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	app.checkpoint()
	store.Close()
}

// checkpoint writes buffered events to disk and then records the log position,
// in that order, so a crash can repeat a few lines but never lose them.
func (a *App) checkpoint() {
	a.store.Flush()
	a.mu.Lock()
	a.tail.SaveState()
	a.mu.Unlock()
}

func (a *App) loop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	a.store.Prune(a.cfg.RetentionDays, time.Now())
	lastSweep, lastPrune := time.Now(), time.Now()
	for {
		for more := true; more && ctx.Err() == nil; {
			a.mu.Lock()
			more = a.tail.Poll(20000)
			a.catchingUp = more
			a.mu.Unlock()
			a.checkpoint()
		}
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if now.Sub(lastSweep) > 15*time.Second {
				a.pipe.Sweep(now)
				lastSweep = now
			}
			if now.Sub(lastPrune) > time.Hour {
				a.store.Prune(a.cfg.RetentionDays, now)
				lastPrune = now
			}
		}
	}
}
