//go:build ignore

// Overwrites the start of a function in a built Go program, found by name.
// Used by docs/tampering.md on our own build:
//
//	go run demo/patch.go FILE FUNCTION HEXBYTES
package main

import (
	"debug/elf"
	"debug/gosym"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 4 {
		log.Fatal("usage: go run demo/patch.go FILE FUNCTION HEXBYTES")
	}
	file, name := os.Args[1], os.Args[2]
	code, err := hex.DecodeString(os.Args[3])
	check(err)
	program, err := elf.Open(file)
	check(err)
	text := program.Section(".text")
	// Go keeps function names for crash messages, even in stripped programs.
	names, err := program.Section(".gopclntab").Data()
	check(err)
	table, err := gosym.NewTable(nil, gosym.NewLineTable(names, text.Addr))
	check(err)
	for _, f := range table.Funcs {
		if strings.HasSuffix(f.Name, name) {
			out, err := os.OpenFile(file, os.O_WRONLY, 0)
			check(err)
			_, err = out.WriteAt(code, int64(f.Entry-text.Addr+text.Offset))
			check(err)
			check(out.Close())
			fmt.Printf("Changed %d bytes at the start of %s\n", len(code), f.Name)
			return
		}
	}
	log.Fatalf("no function called %s", name)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
