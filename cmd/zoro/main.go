// Command zoro is the standalone (baked) form of the zoro ompig-slim
// extension: ompig-slim spawns this binary and speaks the PiG extension
// protocol over PIG_EXT_SOCKET. The binary's file name must match the
// registered extension identity ("zoro").
package main

import (
	"fmt"
	"os"

	zoro "github.com/tmih06/zoro/zoro"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--install-assets" {
		if err := zoro.InstallAssets(); err != nil {
			fmt.Fprintln(os.Stderr, "zoro install assets:", err)
			os.Exit(1)
		}
		return
	}
	if err := zoro.Extension().Run(); err != nil {
		fmt.Fprintln(os.Stderr, "zoro extension:", err)
		os.Exit(1)
	}
}
