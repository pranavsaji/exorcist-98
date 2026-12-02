package main

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("k8s-readonly", "1.2.0")

	listPods := mcp.NewTool("list_pods",
		mcp.WithDescription("List pods in a namespace with their phase, restart count and age. "+
			"Read-only: uses the kubeconfig context selected at startup and never mutates the cluster. "+
			"For CrashLoopBackOff pods, follow up with get_pod_logs using previous=true."),
		mcp.WithString("namespace", mcp.Required(), mcp.Description("Kubernetes namespace, e.g. 'payments'.")),
		mcp.WithString("label_selector", mcp.Description("Optional selector such as 'app=api,tier=web'.")),
	)
	s.AddTool(listPods, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return listPodsHandler(ctx, req)
	})

	_ = server.ServeStdio(s)
}
