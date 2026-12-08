package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/OcheOps/cloud-abuse-defender/internal/cloudtrail"
)

// maxLogFiles bounds how many files one directory read may load.
const maxLogFiles = 100000

// loadEvents reads one CloudTrail log file, or every log file under a
// directory (the layout "aws s3 sync" produces from a trail's bucket). Events
// from all files are merged, de-duplicated by event ID and sorted.
func loadEvents(path string) ([]cloudtrail.Event, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return loadFile(path, cloudtrail.Replay)
	}
	var files []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			// Digest files prove log integrity; they are not event logs.
			if p != path && (strings.HasPrefix(name, ".") || name == "CloudTrail-Digest") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasPrefix(name, ".") && (strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".json.gz")) {
			files = append(files, p)
			if len(files) > maxLogFiles {
				return fmt.Errorf("%s holds more than %d log files; point -file at a smaller part of it", path, maxLogFiles)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s contains no .json or .json.gz files", path)
	}
	sort.Strings(files)
	seen := map[string]bool{}
	var events []cloudtrail.Event
	for _, f := range files {
		evs, err := loadFile(f, cloudtrail.Replay)
		if err != nil {
			return nil, err
		}
		for _, ev := range evs {
			if !seen[ev.EventID] {
				seen[ev.EventID] = true
				events = append(events, ev)
			}
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].Time.Equal(events[j].Time) {
			return events[i].Time.Before(events[j].Time)
		}
		return events[i].EventID < events[j].EventID
	})
	return events, nil
}
