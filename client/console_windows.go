package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func enableVirtualTerminal() {
	hOut := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(hOut, &mode); err == nil {
		_ = windows.SetConsoleMode(hOut, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	}
}

// enableSingleKeyInput disables line buffering and echo while keeping Ctrl+C signal handling.
// Returns a restore function.
func enableSingleKeyInput() func() {
	hIn := windows.Handle(os.Stdin.Fd())
	var origMode uint32
	if err := windows.GetConsoleMode(hIn, &origMode); err != nil {
		return func() {}
	}
	newMode := (origMode &^ (windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT)) | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(hIn, newMode); err != nil {
		return func() {}
	}
	return func() {
		_ = windows.SetConsoleMode(hIn, origMode)
	}
}

func copyToClipboard(text string) error {
	cmd := exec.Command("clip")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
