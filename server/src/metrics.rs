//! Prometheus text-format metrics without a metrics dependency: request
//! counters and latency histograms per route pattern, plus a few gauges.

use std::{collections::BTreeMap, fmt::Write, sync::Mutex, time::Duration};

const BUCKETS: [f64; 11] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Default)]
struct Series {
    count: u64,
    sum_secs: f64,
    /// Cumulative counts: `buckets[i]` is the number of samples `<= BUCKETS[i]`.
    buckets: [u64; BUCKETS.len()],
}

/// A single gauge rendered as `name{labels} value`.
pub struct Gauge {
    pub name: &'static str,
    pub help: &'static str,
    pub value: f64,
    pub labels: Vec<(&'static str, String)>,
}

impl Gauge {
    pub fn new(name: &'static str, help: &'static str, value: f64) -> Self {
        Self {
            name,
            help,
            value,
            labels: Vec::new(),
        }
    }

    pub fn label(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.labels.push((name, value.into()));
        self
    }
}

/// Request metrics of one running server.
#[derive(Default)]
pub struct Metrics {
    /// Keyed by method, route pattern and status code.
    series: Mutex<BTreeMap<(String, String, u16), Series>>,
}

impl Metrics {
    pub fn record(&self, method: &str, route: &str, status: u16, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let mut series = self.series.lock().unwrap_or_else(|e| e.into_inner());
        let entry = series.entry((method.to_string(), route.to_string(), status)).or_default();
        entry.count += 1;
        entry.sum_secs += secs;
        for (i, bucket) in BUCKETS.iter().enumerate() {
            if secs <= *bucket {
                entry.buckets[i] += 1;
            }
        }
    }

    pub fn render(&self, gauges: &[Gauge]) -> String {
        let series = self.series.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::with_capacity(4096);
        // Gauges sharing a name form one family: HELP and TYPE are written once, values follow.
        let mut previous: Option<&'static str> = None;
        for gauge in gauges {
            let Gauge {
                name,
                help,
                value,
                labels,
            } = gauge;
            if previous != Some(name) {
                let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} gauge\n");
                previous = Some(name);
            }
            let labels = labels
                .iter()
                .map(|(label, value)| format!("{label}=\"{}\"", quote(value)))
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(out, "{name}{{{labels}}} {value}");
        }

        let _ = writeln!(
            out,
            "# HELP monica_cloud_http_requests_total HTTP requests handled, by method, route pattern and status code.\n# TYPE monica_cloud_http_requests_total counter"
        );
        let mut histograms: BTreeMap<&str, Series> = BTreeMap::new();
        for ((method, route, status), s) in series.iter() {
            let _ = writeln!(
                out,
                "monica_cloud_http_requests_total{{method=\"{}\",route=\"{}\",status=\"{status}\"}} {}",
                quote(method),
                quote(route),
                s.count
            );
            let total = histograms.entry(route).or_default();
            total.count += s.count;
            total.sum_secs += s.sum_secs;
            for (i, bucket) in s.buckets.iter().enumerate() {
                total.buckets[i] += bucket;
            }
        }

        let _ = writeln!(
            out,
            "# HELP monica_cloud_http_request_duration_seconds Request latency by route pattern.\n# TYPE monica_cloud_http_request_duration_seconds histogram"
        );
        for (route, total) in histograms {
            for (i, bucket) in BUCKETS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "monica_cloud_http_request_duration_seconds_bucket{{route=\"{}\",le=\"{bucket}\"}} {}",
                    quote(route),
                    total.buckets[i]
                );
            }
            let _ = writeln!(
                out,
                "monica_cloud_http_request_duration_seconds_bucket{{route=\"{}\",le=\"+Inf\"}} {}\nmonica_cloud_http_request_duration_seconds_sum{{route=\"{}\"}} {}\nmonica_cloud_http_request_duration_seconds_count{{route=\"{}\"}} {}",
                quote(route),
                total.count,
                quote(route),
                total.sum_secs,
                quote(route),
                total.count
            );
        }
        out
    }
}

fn quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text() {
        let metrics = Metrics::default();
        metrics.record("GET", "/api/v1/items/{id}", 200, Duration::from_millis(12));
        metrics.record("GET", "/api/v1/sends", 500, Duration::from_secs(2));
        let text = metrics.render(&[
            Gauge::new("monica_cloud_test", "test gauge", 1.0),
            Gauge::new("monica_cloud_test_labeled", "labeled", 2.0).label("state", "idle"),
        ]);
        assert!(text.contains("# TYPE monica_cloud_http_requests_total counter"));
        assert!(text.contains(
            "monica_cloud_http_requests_total{method=\"GET\",route=\"/api/v1/items/{id}\",status=\"200\"} 1"
        ));
        assert!(text.contains(
            "monica_cloud_http_request_duration_seconds_bucket{route=\"/api/v1/items/{id}\",le=\"0.025\"} 1"
        ));
        assert!(
            text.contains(
                "monica_cloud_http_request_duration_seconds_bucket{route=\"/api/v1/items/{id}\",le=\"+Inf\"} 1"
            )
        );
        assert!(text.ends_with("monica_cloud_http_request_duration_seconds_count{route=\"/api/v1/sends\"} 1\n"));
        assert!(text.contains("monica_cloud_test{} 1\n"));
        assert!(text.contains("monica_cloud_test_labeled{state=\"idle\"} 2\n"));
    }
}
