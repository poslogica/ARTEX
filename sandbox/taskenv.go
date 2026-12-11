package sandbox

// withTaskEnv returns env plus the task identity the runner sets for every
// command in a worker. The runner, not the caller, is the writer: panel env
// variables starting with ARTEX_ are filtered out (CONTRACT.md §3), and a
// task's commands must not be able to claim another task's id.
func withTaskEnv(env map[string]string, taskID string) map[string]string {
	out := make(map[string]string, len(env)+1)
	for k, v := range env {
		out[k] = v
	}
	out[EnvTaskID] = taskID
	return out
}
