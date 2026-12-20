//go:build wintun

package main

import _ "embed"

//go:embed wintun.dll
var bundledDriver []byte

func init() { driver = bundledDriver }
