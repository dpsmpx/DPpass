package bridge

import "github.com/xtls/xray-core/transport/pipe"

func serviceTestPipe(limit int32) (*pipe.Reader, *pipe.Writer) {
	return pipe.New(pipe.WithSizeLimit(limit))
}
