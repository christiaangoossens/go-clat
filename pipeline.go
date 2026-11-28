package main

import (
	"sync"

	"github.com/christiaangoossens/go-siit"
)

// packetBuffer holds one packet read from the tun.
type packetBuffer struct {
	data   [readBufferSize]byte
	length int
}

func (b *packetBuffer) packet() siit.Packet {
	return siit.Packet(b.data[:b.length])
}

// translationWorker handles the queued packets of one direction in order, in a goroutine of its own.
type translationWorker struct {
	queue chan *packetBuffer
	done  sync.WaitGroup
}

// startTranslating starts a worker that calls handle for each queued packet and then returns the buffer to the pool.
func startTranslating(buffers *sync.Pool, handle func(siit.Packet)) *translationWorker {
	worker := &translationWorker{queue: make(chan *packetBuffer, translationQueueLength)}

	worker.done.Go(func() {
		for buffer := range worker.queue {
			handle(buffer.packet())
			buffers.Put(buffer)
		}
	})

	return worker
}

// stop waits until the queued packets are handled.
func (w *translationWorker) stop() {
	close(w.queue)
	w.done.Wait()
}
