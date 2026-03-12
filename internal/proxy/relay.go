package proxy

import (
	"io"
	"sync"
)

type relayResult struct {
	upload   int64 // client -> telegram
	download int64 // telegram -> client
}

func relay(client io.ReadWriteCloser, server io.ReadWriteCloser) relayResult {
	var result relayResult
	var wg sync.WaitGroup

	wg.Add(2)

	// client -> server
	go func() {
		defer wg.Done()
		n, _ := io.Copy(server, client)
		result.upload = n
		server.Close()
	}()

	// server -> client
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, server)
		result.download = n
		client.Close()
	}()

	wg.Wait()
	return result
}
