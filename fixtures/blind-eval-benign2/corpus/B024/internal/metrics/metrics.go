package metrics

import "github.com/prometheus/client_golang/prometheus"

var JobsProcessed = prometheus.NewCounterVec(
	prometheus.CounterOpts{Name: "jobs_processed_total", Help: "Jobs processed."},
	[]string{"queue", "status"},
)

func init() { prometheus.MustRegister(JobsProcessed) }
