package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/xyhez/NoteServer/internal/app"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := app.LoadConfig()
	if err != nil {
		logger.Error("加载配置失败", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	server, err := app.New(ctx, cfg, logger)
	if err != nil {
		logger.Error("启动服务失败", "err", err)
		os.Exit(1)
	}
	defer server.Close()

	logger.Info("noteserver 监听中", "addr", cfg.ListenAddr)
	if err := server.Run(ctx); err != nil {
		logger.Error("服务异常退出", "err", err)
		os.Exit(1)
	}
	logger.Info("noteserver 已优雅退出")
}
