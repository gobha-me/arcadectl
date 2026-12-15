// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package kube

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
)

// Exercise a real stop signal with a slow game fixture. The parent models the
// kubelet's forced termination deadline using the planned Pod budget.
func TestSlowWorldSave(t *testing.T) {
	if os.Getenv("ARCADECTL_SLOW_SAVE_FIXTURE") == "1" {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM)
		defer signal.Stop(stop)
		fmt.Println("ready")
		<-stop
		time.Sleep(31 * time.Second)
		fmt.Println("saved")
		return
	}
	if testing.Short() {
		t.Skip("requires a save longer than the default 30 seconds")
	}
	t.Parallel()
	server := testServer("factory", "factorio", arcadev1alpha1.DesiredStateRunning)
	plan, err := Build(server, factorio.Definition())
	if err != nil {
		t.Fatal(err)
	}
	grace := plan.Workload.Spec.Template.Spec.TerminationGracePeriodSeconds
	if grace == nil {
		t.Fatal("missing termination grace")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSlowWorldSave$")
	cmd.Env = append(os.Environ(), "ARCADECTL_SLOW_SAVE_FIXTURE=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	if !lines.Scan() || lines.Text() != "ready" {
		cancel()
		t.Fatalf("fixture failed to start: %v", cmd.Wait())
	}
	deadline := time.AfterFunc(time.Duration(*grace)*time.Second, cancel)
	defer deadline.Stop()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	saved := lines.Scan() && lines.Text() == "saved"
	if err := cmd.Wait(); err != nil || !saved {
		t.Fatalf("save before %ds deadline: saved=%t, exit=%v", *grace, saved, err)
	}
}
