package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

type transferStatsKey struct{}

// Used only by callers that verify the full digest against trusted metadata.
func transferComponent(ctx context.Context, c *http.Client, address string, size int64) ([]byte, error) {
	if size <= 0 || size > 512<<20 {
		return nil, fmt.Errorf("недопустимый размер пакета")
	}
	return transferWithCache(ctx, c, address, size, resumePackage(ctx, address, size))
}
func transferWithCache(ctx context.Context, c *http.Client, address string, size int64, cache *partialPackage) ([]byte, error) {
	var buf bytes.Buffer
	if cache != nil {
		buf.Write(cache.load())
		defer func() { cache.save(buf.Bytes()) }()
	}
	report, _ := ctx.Value(downloadCallbackKey{}).(func(int32))
	if report != nil {
		report(0)
		defer report(-1)
	}
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second << (attempt - 1)):
			}
		}
		req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
		if err != nil {
			return nil, fmt.Errorf("неверный адрес пакета")
		}
		req.Header.Set("User-Agent", "XProxy-component-check")
		req.Header.Set("Accept-Encoding", "identity")
		offset := int64(buf.Len())
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		res, err := c.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt < 2 {
				continue
			}
			return nil, componentLifecycleProblem{"Не удалось загрузить пакет после трёх попыток", componentLifecycleFailure(err)}
		}
		switch res.StatusCode {
		case 200:
			buf.Reset()
			offset = 0
		case 206:
			if offset == 0 || res.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size) {
				res.Body.Close()
				return nil, fmt.Errorf("сервер вернул неверный диапазон пакета")
			}
		default:
			res.Body.Close()
			if attempt < 2 && (res.StatusCode == 502 || res.StatusCode == 503 || res.StatusCode == 504) {
				continue
			}
			return nil, fmt.Errorf("GitHub ответил HTTP %d", res.StatusCode)
		}
		if res.ContentLength > size-offset {
			res.Body.Close()
			return nil, fmt.Errorf("пакет больше заявленного размера")
		}
		var src io.Reader = io.LimitReader(res.Body, size-offset+1)
		if report != nil {
			started := time.Now()
			stats, _ := ctx.Value(transferStatsKey{}).(func(int64, int64, time.Duration))
			reader := &componentProgressReader{Reader: src, n: offset, total: size}
			reader.report = func(p int32) {
				if stats != nil {
					stats(reader.n-offset, max(0, size-reader.n), time.Since(started))
				}
				report(p)
			}
			src = reader
		}
		if cache != nil {
			src = &checkpointReader{src: src, buf: &buf, cache: cache, last: offset}
		}
		_, err = buf.ReadFrom(src)
		res.Body.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if int64(buf.Len()) > size {
			return nil, fmt.Errorf("пакет больше заявленного размера")
		}
		if int64(buf.Len()) == size {
			if err == nil {
				return buf.Bytes(), nil
			}
			buf.Reset()
		}
	}
	return nil, fmt.Errorf("загрузка прервалась после трёх попыток (%d из %d байт)", buf.Len(), size)
}
