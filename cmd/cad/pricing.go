package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/OcheOps/cloud-abuse-defender/internal/cost"
)

// stringList is a flag that can be given several times.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// runPricingImport builds an EC2 pricing table from AWS Price List output.
// It reads files only; fetching them is left to the operator's AWS CLI.
func runPricingImport(args []string, stdout, stderr io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("cad pricing-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var files stringList
	fs.Var(&files, "file", `output of "aws pricing get-products --service-code AmazonEC2" (repeat for several regions); required`)
	version := fs.String("version", "", "version name for the table; defaults to aws-ec2-<today>")
	if _, ok := parseFlags(fs, args, stderr); !ok {
		return 2
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "-file is required")
		return 2
	}
	var imp cost.PriceListImport
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		err = cost.ImportEC2PriceList(f, &imp)
		f.Close()
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", path, err)
			return 2
		}
	}
	day := now.UTC().Truncate(24 * time.Hour)
	if *version == "" {
		*version = "aws-ec2-" + day.Format("2006-01-02")
	}
	table := cost.EC2PricingTable{
		Version:       *version,
		Provider:      "aws-ec2",
		Currency:      "USD",
		EffectiveDate: day,
		Source:        "AWS Price List API (aws pricing get-products): on-demand, Linux, shared tenancy, imported by cad pricing-import",
		Regions:       imp.Regions,
	}
	if err := table.Validate(); err != nil {
		fmt.Fprintf(stderr, "%v (did the files contain any Linux on-demand prices?)\n", err)
		return 2
	}
	types := 0
	for _, t := range imp.Regions {
		types += len(t)
	}
	fmt.Fprintf(stderr, "imported %d prices in %d region(s); skipped %d other products\n", types, len(imp.Regions), imp.Skipped)
	return encode(stdout, stderr, table)
}
