package main

// Minimal implementation of the Zoraxy plugin handshake (introspect and
// configure), written against Zoraxy 3.3.x. Field names follow
// src/mod/plugins/zoraxy_plugin/zoraxy_plugin.go in the Zoraxy repository.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

type introSpect struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Author        string `json:"author"`
	AuthorContact string `json:"author_contact"`
	Description   string `json:"description"`
	URL           string `json:"url"`
	Type          int    `json:"type"` // 0 = router, 1 = utilities
	VersionMajor  int    `json:"version_major"`
	VersionMinor  int    `json:"version_minor"`
	VersionPatch  int    `json:"version_patch"`

	DynamicCaptureSniff   string `json:"dynamic_capture_sniff"`
	DynamicCaptureIngress string `json:"dynamic_capture_ingress"`
	UIPath                string `json:"ui_path"`
}

type configureSpec struct {
	Port         int `json:"port"`
	RuntimeConst struct {
		ZoraxyVersion string `json:"zoraxy_version"`
	} `json:"runtime_const"`
}

// handshake prints the introspect JSON and exits when asked to, otherwise it
// returns the configuration Zoraxy passed on the command line.
func handshake(spec *introSpect) (*configureSpec, error) {
	args := os.Args[1:]
	for i, a := range args {
		switch {
		case a == "-introspect":
			js, _ := json.MarshalIndent(spec, "", " ")
			fmt.Println(string(js))
			os.Exit(0)
		case strings.HasPrefix(a, "-configure="):
			return parseConfigure(a[len("-configure="):])
		case a == "-configure" && i+1 < len(args):
			return parseConfigure(args[i+1])
		}
	}
	return nil, errors.New("no -configure flag: this binary is started by Zoraxy")
}

func parseConfigure(s string) (*configureSpec, error) {
	var c configureSpec
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return nil, err
	}
	if c.Port <= 0 || c.Port > 65535 {
		return nil, errors.New("invalid port in -configure")
	}
	return &c, nil
}
