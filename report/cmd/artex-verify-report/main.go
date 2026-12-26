// Command artex-verify-report checks an Ed25519-signed ARTEX client report
// offline: exit 0 means the signature matched the content, exit 1 means the
// report was forged or modified, exit 2 means usage or configuration problems
// (missing key, unreadable file). Standard library only.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Autumn-27/artex/report"
)

func main() {
	os.Exit(run())
}

func run() int {
	key := flag.String("key", os.Getenv("ARTEX_REPORT_VERIFY_KEY"), "hex Ed25519 public key (or ARTEX_REPORT_VERIFY_KEY)")
	quiet := flag.Bool("quiet", false, "print nothing on success; exit code only")
	flag.Parse()

	if flag.NArg() != 1 || *key == "" {
		fmt.Fprintln(os.Stderr, "usage: artex-verify-report -key <hex-public-key> <report.md>")
		return 2
	}
	raw, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read report: %v\n", err)
		return 2
	}
	if _, err := hex.DecodeString(*key); err != nil {
		fmt.Fprintf(os.Stderr, "invalid key: must be a hex Ed25519 public key\n")
		return 2
	}
	os.Setenv("ARTEX_REPORT_VERIFY_KEY", *key)
	ok, info, err := report.VerifyReport(raw)
	if err != nil {
		if *quiet {
			return 1
		}
		out, _ := json.Marshal(info)
		fmt.Fprintf(os.Stderr, "VERIFY FAIL: %v\n%s\n", err, out)
		return 1
	}
	if !ok {
		if *quiet {
			return 1
		}
		out, _ := json.MarshalIndent(info, "", "  ")
		fmt.Fprintf(os.Stderr, "VERIFY FAIL: signature does not match the report content\n%s\n", out)
		return 1
	}
	if !*quiet {
		out, _ := json.MarshalIndent(info, "", "  ")
		fmt.Printf("VALID\n%s\n", out)
	}
	return 0
}
