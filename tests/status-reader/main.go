// Command status-reader is a test fixture for cross-process clock checks.
package main

import (
	"encoding/json"
	"os"

	"github.com/aisenseapi/aamio-go"
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if err := json.NewEncoder(os.Stdout).Encode(aamio.ReadLocalStatus(os.Args[1])); err != nil {
		os.Exit(1)
	}
}
