package internal

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/tidwall/gjson"

	"golang.org/x/term"

	"github.com/urfave/cli/v2"

	"github.com/ossf/osv-schema/tools/osv-linter/internal/checks"
	"github.com/ossf/osv-schema/tools/osv-linter/internal/pkgchecker"
)

// Content represents the content of a file to be linted.
type Content struct {
	filename string
	bytes    []byte
}

// Config defines the arguments for lint().
type Config struct {
	checks           []*checks.CheckDef // which checks to run.
	ecosystems       []string           // which ecosystems to limit package checks to.
	verbose          bool               // whether to emit verbose output.
	json             bool               // whether to output results as JSON.
	newEcosystem     bool               // whether to ignore certain checks for new ecosystems.
	includeWithdrawn bool               // whether to include withdrawn records which are skipped by default.
}

func lint(content *Content, config *Config) (findings []checks.CheckError) {
	// Parse file into JSON
	if !gjson.ValidBytes(content.bytes) {
		log.Printf("%q: invalid JSON", content.filename)
	}

	record := gjson.ParseBytes(content.bytes)
	// Skip checks for withdrawn records unless explicitly included.
	if !config.includeWithdrawn {
		if record.Get("withdrawn").Exists() {
			return
		}
	}

	checkConfig := checks.Config{
		Verbose:      config.verbose,
		Ecosystems:   config.ecosystems,
		NewEcosystem: config.newEcosystem,
	}

	for _, check := range config.checks {
		if config.verbose && !config.json {
			fmt.Printf("Running %q check on %q\n", check.Name, content.filename)
		}
		checkFindings := check.Run(&record, &checkConfig)
		if checkFindings != nil && config.verbose {
			log.Printf("%q: %q: %#v", content.filename, check.Name, checkFindings)
		}
		findings = append(findings, checkFindings...)
	}
	return findings
}

// LintCommand is the entry point for the "lint" CLI command.
func LintCommand(cCtx *cli.Context) error {
	// List check collections.
	if cCtx.String("collection") == "list" {
		fmt.Printf("Available check collections:\n\n")
		for _, collection := range checks.Collections {
			fmt.Printf("%s: %s\n", collection.Name, collection.Description)
			for _, check := range collection.Checks {
				fmt.Printf("\t%s: (%s): %s\n", check.Code, check.Name, check.Description)
			}
		}
		return nil
	}

	// List all available checks.
	if slices.Contains(cCtx.StringSlice("checks"), "list") {
		fmt.Printf("Available checks:\n\n")
		for _, check := range checks.CollectionFromName("ALL").Checks {
			fmt.Printf("%s: (%s): %s\n", check.Code, check.Name, check.Description)
		}
		return nil
	}

	// List all supported ecosystems.
	if slices.Contains(cCtx.StringSlice("ecosystems"), "list") {
		fmt.Printf("Supported ecosystems:\n\n")
		for _, ecosystem := range pkgchecker.SupportedEcosystems {
			fmt.Printf("%s\n", ecosystem)
		}
		return nil
	}

	// Check for things to check.
	if !cCtx.Args().Present() && term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("no files to check (use - for stdin)")
	}

	var checksToBeRun []*checks.CheckDef

	// Run just individual checks.
	for _, checkRequested := range cCtx.StringSlice("checks") {
		// Check the requested check exists.
		check := checks.FromCode(checkRequested)
		if check == nil {
			return fmt.Errorf("%q is not a valid check (use \"list\" to see all available checks)", checkRequested)
		}
		checksToBeRun = append(checksToBeRun, check)
	}

	// Run all the checks in a collection, if no specific checks requested.
	if checksToBeRun == nil && cCtx.String("collection") != "" {
		if cCtx.Bool("verbose") && !cCtx.Bool("json") { // Don't print this to stdout if JSON output is enabled
			if cCtx.Args().Present() {
				fmt.Printf("Running %q check collection on %q\n", cCtx.String("collection"), cCtx.Args().Slice())
			} else {
				fmt.Printf("Running %q check collection on <stdin>\n", cCtx.String("collection"))
			}
		}
		// Check the requested check collection exists.
		collection := checks.CollectionFromName(cCtx.String("collection"))
		if collection == nil {
			return fmt.Errorf("%q is not a valid check collection", cCtx.String("collection"))
		}
		checksToBeRun = collection.Checks
	}

	config := &Config{
		verbose:          cCtx.Bool("verbose"),
		checks:           checksToBeRun,
		ecosystems:       cCtx.StringSlice("ecosystems"),
		json:             cCtx.Bool("json"),
		newEcosystem:     cCtx.Bool("new-ecosystem"),
		includeWithdrawn: cCtx.Bool("include-withdrawn"),
	}

	perFileFindings := checkPaths(cCtx.Args().Slice(), config, cCtx.Int("parallel"))

	if cCtx.Bool("json") {
		bw := bufio.NewWriter(os.Stdout)
		enc := json.NewEncoder(bw)
		enc.SetIndent("", "  ")
		if err := enc.Encode(perFileFindings); err != nil {
			log.Printf("Error marshalling findings to JSON: %v", err)
			return fmt.Errorf("internal error: could not format results as JSON: %w", err)
		}
		if err := bw.Flush(); err != nil {
			log.Printf("Error marshalling findings to JSON: %v", err)
			return fmt.Errorf("internal error: could not format results as JSON: %w", err)
		}
	} else {
		for filename, findings := range perFileFindings {
			fmt.Printf("%s:\n", filename)
			for _, finding := range findings {
				fmt.Printf("\t * %s\n", finding.Error())
			}
		}
	}

	if len(perFileFindings) > 0 {
		return errors.New("found errors")
	}
	return nil
}

func checkFile(fileToCheck string, config *Config) ([]checks.CheckError, error) {
	var recordBytes []byte
	var err error
	// Special case for stdin.
	if fileToCheck == "<stdin>" {
		recordBytes, err = io.ReadAll(os.Stdin)
	} else {
		recordBytes, err = os.ReadFile(fileToCheck)
	}
	if err != nil {
		return nil, err
	}
	return lint(&Content{filename: fileToCheck, bytes: recordBytes}, config), nil
}

func checkPaths(paths []string, config *Config, parallel int) map[string][]checks.CheckError {
	if parallel < 1 {
		parallel = 1
	}

	pathsCh := make(chan string, max(parallel*4, 64))

	var (
		mu              sync.Mutex
		perFileFindings = map[string][]checks.CheckError{}
		wg              sync.WaitGroup
	)

	for range parallel {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for fileToCheck := range pathsCh {
				findings, err := checkFile(fileToCheck, config)
				if err != nil {
					log.Printf("%v, skipping", err)
					continue
				}
				if len(findings) > 0 {
					mu.Lock()
					perFileFindings[fileToCheck] = findings
					mu.Unlock()
				}
			}
		}()
	}

	yielded := 0
	for _, thingToCheck := range paths {
		// Special case "-" for stdin.
		if thingToCheck == "-" {
			pathsCh <- "<stdin>"
			yielded++
			continue
		}

		fileInfo, err := os.Stat(thingToCheck)
		if err != nil {
			log.Printf("%v, skipping", err)
			continue
		}

		if fileInfo.IsDir() {
			dirCount := 0
			err := filepath.WalkDir(thingToCheck, func(f string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !d.IsDir() && filepath.Ext(d.Name()) == ".json" {
					pathsCh <- f
					dirCount++
					yielded++
				}
				return nil
			})
			if err != nil {
				log.Printf("%v, skipping", err)
				continue
			}
			if config.verbose {
				log.Printf("Found %d files in %q", dirCount, thingToCheck)
			}
		} else {
			pathsCh <- thingToCheck
			yielded++
		}
	}

	// Default to stdin if no files were specified.
	if yielded == 0 {
		pathsCh <- "<stdin>"
	}

	close(pathsCh)
	wg.Wait()

	return perFileFindings
}
