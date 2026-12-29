// Đọc 80% / ghi 20% qua Kong, tốc độ đến cố định (RATE req/s); warm-up rồi 3 lần đo, mỗi lần DUR giây.
import http from 'k6/http';
import { check } from 'k6';
import exec from 'k6/execution';

const T = JSON.parse(__ENV.TOKENS); // [{token, docs:[id]}]
const RATE = Number(__ENV.RATE || 60), DUR = Number(__ENV.DUR || 60), WARM = 8;
const scenarios = {}, thresholds = {};
[['warm', 0, WARM], ['run1', WARM, DUR], ['run2', WARM + DUR, DUR], ['run3', WARM + 2 * DUR, DUR]].forEach(([n, at, d]) => {
  scenarios[n] = { executor: 'constant-arrival-rate', rate: RATE, timeUnit: '1s', duration: `${d}s`, startTime: `${at}s`,
                   preAllocatedVUs: 30, maxVUs: 100, gracefulStop: '2s' };
  thresholds[`http_req_duration{scenario:${n}}`] = ['max>=0'];
  thresholds[`http_req_failed{scenario:${n}}`] = ['rate<=1'];
  thresholds[`http_reqs{scenario:${n}}`] = ['count>=0'];
});
export const options = { scenarios, thresholds, summaryTrendStats: ['p(50)', 'p(95)', 'p(99)', 'avg'] };

export default function () {
  const u = T[exec.scenario.iterationInTest % T.length], id = u.docs[exec.scenario.iterationInTest % u.docs.length];
  const headers = { Authorization: `Bearer ${u.token}`, 'Content-Type': 'application/json' };
  const r = exec.scenario.iterationInTest % 5 === 0
    ? http.put(`http://kong:8000/docs/${id}`, JSON.stringify({ title: `Hợp đồng ${id}` }), { headers, tags: { op: 'write' } })
    : http.get(`http://kong:8000/docs/${id}`, { headers, tags: { op: 'read' } });
  check(r, { 200: (x) => x.status === 200 });
}
export function handleSummary(d) {
  const out = {};
  ['run1', 'run2', 'run3'].forEach((n) => {
    const v = d.metrics[`http_req_duration{scenario:${n}}`].values;
    out[n] = { p50: v['p(50)'], p95: v['p(95)'], p99: v['p(99)'], n: d.metrics[`http_reqs{scenario:${n}}`].values.count,
               failed: d.metrics[`http_req_failed{scenario:${n}}`].values.rate };
  });
  return { stdout: 'RESULT ' + JSON.stringify(out) + '\n' };
}
