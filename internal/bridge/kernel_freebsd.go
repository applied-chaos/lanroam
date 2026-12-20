package bridge

// OpenKernel opens the FreeBSD backend; it holds no handles, so it cannot fail.
func OpenKernel(hostBridge string) (OSKernel, error) {
	return NewFreeBSD(hostBridge, ExecRunner), nil
}
