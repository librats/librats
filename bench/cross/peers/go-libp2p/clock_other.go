//go:build !windows

package main

import "time"

var epoch = time.Now()

func nanotime() int64 { return time.Since(epoch).Nanoseconds() }
