# Host features

[FeatureExtractor](../triagelattice/predictive/features.py) builds one vector per host from the alert window, the network graph, and the asset registry. [AnomalyDetector](../triagelattice/predictive/anomaly.py) passes the vectors to an Isolation Forest. The default alert window is 300 seconds.

| Feature | Calculation |
| --- | --- |
| `f_alert_count` | Alerts with this host as source or destination. |
| `f_out_in_ratio` | Outbound alerts divided by inbound alerts, with a minimum denominator of 1. |
| `f_unique_peers` | Distinct peers across inbound and outbound alerts. |
| `f_unique_dst_ports` | Distinct nonzero destination ports in outbound alerts. |
| `f_severity_sum` | Sum of alert severity weights. Low is 1, medium is 2, high is 3.5, and critical is 5. |
| `f_weighted_degree` | Sum of incoming and outgoing edge weights in the directed graph. |
| `f_new_peer_ratio` | Share of peers the extractor had yet to record for the host when it computed this vector. |
| `f_protected_touch` | Alerts involving a protected peer plus the number of distinct protected neighbors in the graph. |
| `f_port_entropy` | Shannon entropy of outbound destination ports, divided by the base-2 logarithm of the distinct port count plus 1. It is zero for fewer than two distinct ports. |
| `f_centrality` | The graph's cached PageRank score for this host. |
| `f_fanout_rate` | Distinct peers divided by the alert count, with a minimum denominator of 1. |
| `f_burst_regularity` | One minus the coefficient of variation of positive arrival gaps, clipped to 0–1. It is zero with fewer than six arrivals or four positive gaps. |

The order follows `FEATURE_NAMES` in [features.py](../triagelattice/predictive/features.py). The dashboard uses the same keys to explain which inputs contributed to an anomaly score. See [Evaluation](EVALUATION.md#2-detection-quality) for the detection results on synthetic data.
