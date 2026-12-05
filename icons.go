package main

import (
	_ "embed"
	"net/http"
	"strconv"
)

//go:embed assets/favicon.svg
var antigravityFaviconSVG []byte

//go:embed assets/apple-touch-icon.png
var antigravityAppleTouchIconPNG []byte

func serveFaviconSVG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Length", strconv.Itoa(len(antigravityFaviconSVG)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(antigravityFaviconSVG)
	}
}

func serveAppleTouchIconPNG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Length", strconv.Itoa(len(antigravityAppleTouchIconPNG)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(antigravityAppleTouchIconPNG)
	}
}
