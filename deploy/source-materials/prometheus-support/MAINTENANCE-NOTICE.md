# Maintenance notice (supplement)

Candidate maintenance of Prometheus v3.13.7, upstream commit 8d4afb1da02452495817b84b30206c3ef13415e2. The Prometheus authors, original Apache-2.0 LICENSE and NOTICE and separate dependency license terms remain unchanged.

The tracing compatibility patch is exactly the one-import update contained in official upstream commit 1b65056982c6b4b580395b9cd9ec66510dfd12b9, tracing/tracing.go blob fa3cb7e3b9929bea13fe8068886ac330304d85ba. It aligns the semantic convention import with OpenTelemetry SDK v1.48.0, without changing original assertions or discarding previous failures.

The maintained Go locks and earlier reviewed UI source changes are separate maintenance inputs. Actual linked/embedded dependency notices, corresponding source and final role identity remain subject to real build and evidence. This notice supplements, never replaces, upstream LICENSE/NOTICE and dependency notices. No released image, blanket vulnerability waiver or completed legal scope is claimed.
