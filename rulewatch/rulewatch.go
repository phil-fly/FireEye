// Package rulewatch reloads a FireEye engine when a rule directory changes.
package rulewatch

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/rulefile"
)

const defaultDebounce = 100 * time.Millisecond

// Options controls directory reload behavior.
type Options struct {
	// LoadOptions are applied to the initial load and every reload.
	LoadOptions fireeye.LoadOptions
	// Debounce coalesces related filesystem events. Values <= 0 use 100ms.
	Debounce time.Duration
	// OnError receives non-fatal watcher and reload errors synchronously.
	OnError func(error)
}

// Run loads provider once and then blocks until ctx is canceled or the
// filesystem watcher fails. A failed reload is reported through OnError and
// leaves the engine's previous snapshot active.
func Run(ctx context.Context, engine *fireeye.Engine, provider *rulefile.DirectoryProvider, opts Options) error {
	if ctx == nil {
		return fmt.Errorf("run rule watcher: context is nil")
	}
	if engine == nil {
		return fmt.Errorf("run rule watcher: engine is nil")
	}
	if provider == nil {
		return fmt.Errorf("run rule watcher: provider is nil")
	}
	if strings.TrimSpace(provider.Directory()) == "" {
		return rulefile.ErrDirectoryNotSet
	}
	if ctx.Err() != nil {
		return nil
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("create rule watcher: %w", err)
	}
	defer watcher.Close()

	if err := watcher.Add(provider.Directory()); err != nil {
		return fmt.Errorf("watch rule directory %q: %w", provider.Directory(), err)
	}
	if err := engine.LoadFromProvider(ctx, provider, opts.LoadOptions); err != nil {
		return fmt.Errorf("load initial rule snapshot: %w", err)
	}

	debounce := opts.Debounce
	if debounce <= 0 {
		debounce = defaultDebounce
	}

	var timer *time.Timer
	var timerC <-chan time.Time
	scheduleReload := func() {
		if timer == nil {
			timer = time.NewTimer(debounce)
			timerC = timer.C
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(debounce)
		timerC = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-watcher.Events:
			if !ok {
				return fmt.Errorf("rule watcher event stream closed")
			}
			if event.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Remove|fsnotify.Rename) != 0 && isRuleInput(event.Name) {
				scheduleReload()
			}
		case watchErr, ok := <-watcher.Errors:
			if !ok {
				return fmt.Errorf("rule watcher error stream closed")
			}
			if opts.OnError != nil {
				opts.OnError(fmt.Errorf("watch rule directory: %w", watchErr))
			}
		case <-timerC:
			timerC = nil
			if err := engine.LoadFromProvider(ctx, provider, opts.LoadOptions); err != nil && ctx.Err() == nil && opts.OnError != nil {
				opts.OnError(fmt.Errorf("reload rule snapshot: %w", err))
			}
		}
	}
}

func isRuleInput(path string) bool {
	return rulefile.IsRuleFile(path)
}
