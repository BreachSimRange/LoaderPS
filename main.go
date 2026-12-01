package main

import (
	"embed"
	"html/template"
	"log"
	"net/http"
	"powershellbuilder/handlers"
	"time"
)

//go:embed templates/*
var content embed.FS

var tpl *template.Template

func init() {
	tpl = template.Must(template.ParseFS(content, "templates/index.html"))
}

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if err := tpl.Execute(w, nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	http.HandleFunc("/build", handlers.BuildHandler)

	// ReadTimeout/WriteTimeout are intentionally left at 0 so slow uploads and
	// large (tens of MB) downloads aren't cut off. ReadHeaderTimeout still
	// protects against slowloris-style header stalls.
	srv := &http.Server{
		Addr:              ":8080",
		Handler:           nil,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	log.Println("[+] Server started at http://localhost:8080")
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("[-] Failed to start server: %v", err)
	}
}
