package daemon

import (
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/fsnotify/fsnotify"
)

// WatchConfig hot-reloads the config on file changes and on SIGHUP.
// It returns once the daemon is torn down.
func (d *Daemon) WatchConfig() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP)

	w, err := fsnotify.NewWatcher()
	if err != nil {
		log.Printf("hot-reload disabled: %v", err)
		<-d.done
		return
	}
	defer w.Close()

	cfgPath := d.ConfigPath()
	dir := filepath.Dir(cfgPath)
	base := filepath.Base(cfgPath)
	if err := w.Add(dir); err != nil {
		log.Printf("hot-reload disabled: cannot watch %s: %v", dir, err)
	}

	for {
		select {
		case <-d.done:
			return
		case <-sig:
			d.reload("SIGHUP")
		case ev, ok := <-w.Events:
			if !ok {
				return
			}
			if filepath.Base(ev.Name) != base {
				continue
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
				// Re-add in case the file was replaced via rename.
				_ = w.Add(dir)
				d.reload("file change")
			}
		case err, ok := <-w.Errors:
			if !ok {
				return
			}
			log.Printf("watcher error: %v", err)
		}
	}
}

func (d *Daemon) reload(reason string) {
	msg, err := d.Reload()
	if err != nil {
		log.Printf("reload (%s) failed: %v", reason, err)
		return
	}
	log.Printf("reload (%s): %s", reason, msg)
}
