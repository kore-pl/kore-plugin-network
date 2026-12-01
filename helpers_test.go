package main

import (
	"log/slog"
	"os"
	"time"
)

// nowForTest 返回测试用的固定起点时间。
func nowForTest() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }

// testLogger 返回丢弃输出的日志器（测试不打协议帧到 stdout）。
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}
