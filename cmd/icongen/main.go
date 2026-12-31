// Command icongen writes the tray icon as an .ico file so go-winres can embed
// it in the executable. Run it after changing internal/tray/icon.go.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/BehlulBulca/dohbridge/internal/tray"
)

func main() {
	out := flag.String("o", "assets/dohbridge.ico", "output path")
	flag.Parse()

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "icongen: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, tray.IconBytes(), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "icongen: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("wrote", *out)
}
