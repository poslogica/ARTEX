package server

import (
	"context"
	"errors"
	"log"
	"strconv"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// cleanupTerminalSandbox removes every runner container for a finished task:
// worker, egress proxy, MCP containers, task recorder and the task network.
// Resuming the task recreates them on demand.
func (s *Server) cleanupTerminalSandbox(taskID string) {
	if s.sandboxClient == nil || s.m == nil || s.m.pg == nil {
		return
	}
	// A task can be resumed after the terminal transition but before the delayed
	// cleanup runs; never remove a live task's sandbox.
	if n, err := strconv.ParseInt(taskID, 10, 64); err == nil {
		if t, err := s.m.pg.GetTask(n); err == nil && !pgdb.IsTerminal(t.Status) {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.sandboxClient.Delete(ctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[sandbox] cleanup terminal task %s: %v", taskID, err)
	}
}

// startTerminalSandboxSweep is a startup/periodic backstop for tasks that
// reached a terminal status before the cleanup hook was installed (or while the
// panel was down). It only deletes terminal tasks.
func (s *Server) startTerminalSandboxSweep() {
	if s.sandboxClient == nil {
		return
	}
	go func() {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
			s.sweepTerminalSandboxes()
		}
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.sweepTerminalSandboxes()
			}
		}
	}()
}

func (s *Server) sweepTerminalSandboxes() {
	if s.m == nil || s.m.pg == nil || s.sandboxClient == nil {
		return
	}
	tasks, err := s.m.pg.ListTasks()
	if err != nil {
		log.Printf("[sandbox] terminal sweep list: %v", err)
		return
	}
	for _, t := range tasks {
		if t == nil || !pgdb.IsTerminal(t.Status) {
			continue
		}
		s.cleanupTerminalSandbox(strconv.FormatInt(t.ID, 10))
	}
}
