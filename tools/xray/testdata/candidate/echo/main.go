//go:build linux

// Отдельный процесс для проверки D-152 и D-153. Сетевых подключений
// не делает. Проверяет защиту двух новых сокетов и отвечает через IPC.
package main

import (
	"io"
	"os"
	"syscall"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--verified-data" {
		os.Exit(1)
	}
	image := os.NewFile(workerproc.VerifiedExecutableFD, "image")
	if image == nil || image.Close() != nil {
		os.Exit(2)
	}
	file := os.NewFile(workerproc.DataFD, "data")
	data, err := workerproc.OpenWorkerData(file)
	_ = file.Close()
	if err != nil {
		os.Exit(3)
	}
	if workerproc.ServeConfiguredData(os.Stdin, os.Stdout, data, start) != nil {
		os.Exit(4)
	}
}

func start(raw []byte) (io.Closer, workerproc.WorkerHandler, error) {
	if string(raw) != "test-echo" {
		return nil, nil, workerproc.ErrConfig
	}
	file := os.NewFile(workerproc.ProtectionFD, "protection")
	client, err := workerproc.NewProtectionClient(file)
	_ = file.Close()
	if err != nil {
		return nil, nil, err
	}
	for _, kind := range []int{syscall.SOCK_STREAM, syscall.SOCK_DGRAM} {
		fd, err := syscall.Socket(syscall.AF_INET, kind|syscall.SOCK_CLOEXEC, 0)
		if err == nil {
			err = client.Protect(fd)
			_ = syscall.Close(fd)
		}
		if err != nil {
			client.Close()
			return nil, nil, err
		}
	}
	return closer{client}, echo, nil
}

func echo(flow *workerproc.WorkerFlow) {
	if flow.Accept() != nil {
		return
	}
	for {
		frame, err := flow.Receive()
		if err != nil {
			return
		}
		if frame.Kind == workerproc.UDPData {
			if len(frame.Data) == 0 {
				return
			}
			// Отдельная команда стенда для аварийного выхода с открытыми
			// TCP и UDP. Для остальных пакетов кодируем адрес назначения,
			// чтобы тест обнаружил пересылку не тому адресату.
			if len(frame.Data) == 1 && frame.Data[0] == 0xff {
				os.Exit(5)
			}
			switch flow.Endpoint().String() {
			case "203.0.113.1:53":
				frame.Data[0] ^= 0x40
			case "[2001:db8::1]:53":
				frame.Data[0] ^= 0x80
			default:
				os.Exit(6)
			}
		}
		err = flow.Send(frame.Kind, frame.Data)
		clear(frame.Data)
		if err != nil || frame.Kind == workerproc.FinishTCP {
			return
		}
	}
}

type closer struct{ client *workerproc.ProtectionClient }

func (c closer) Close() error {
	c.client.Close()
	return nil
}
