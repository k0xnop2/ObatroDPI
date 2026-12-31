//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
)

func setSystemProxy(bool, string) error {
	if os.Getenv("OBATRO_ANDROID") != "" { // proxy'yi uygulamanın VpnService'i ayarlar
		return nil
	}
	return errors.New("otomatik proxy ayarı yalnızca Windows'ta var; elle ayarlayın")
}

func recoverProxy(string) {}

func openBrowser(url string) { exec.Command("xdg-open", url).Start() }
