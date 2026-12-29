// Thông lượng: vòng kín, N VU gọi liên tục (80% đọc / 20% ghi) qua Kong, lần lượt từng mức VU.
// Đo mitigated thì phải tạm tắt giới hạn tốc độ của Kong (bench/run.py tự làm), nếu không chỉ đo được ngưỡng 429.
import http from 'k6/http';
import exec from 'k6/execution';

const T = JSON.parse(__ENV.TOKENS); // [{token, docs:[id]}]
const DUR = Number(__ENV.DUR || 20), WARM = 5, LEVELS = (__ENV.VUS || '16,64').split(',').map(Number);
const scenarios = { warm: { executor: 'constant-vus', vus: 16, duration: `${WARM}s`, gracefulStop: '1s' } }, thresholds = {};
LEVELS.forEach((v, i) => {
  const n = `vu${v}`;
  scenarios[n] = { executor: 'constant-vus', vus: v, duration: `${DUR}s`, startTime: `${WARM + 2 + i * (DUR + 3)}s`, gracefulStop: '1s' };
  thresholds[`http_req_duration{scenario:${n}}`] = ['max>=0'];
  thresholds[`http_req_failed{scenario:${n}}`] = ['rate<=1'];
  thresholds[`http_reqs{scenario:${n}}`] = ['count>=0'];
});
export const options = { scenarios, thresholds, summaryTrendStats: ['p(50)', 'p(95)', 'p(99)'] };

export default function () {
  const i = exec.scenario.iterationInTest + exec.vu.idInTest * 7, u = T[i % T.length], id = u.docs[i % u.docs.length];
  const headers = { Authorization: `Bearer ${u.token}`, 'Content-Type': 'application/json' };
  if (i % 5 === 0) http.put(`http://kong:8000/docs/${id}`, JSON.stringify({ title: `Hợp đồng ${id}` }), { headers });
  else http.get(`http://kong:8000/docs/${id}`, { headers });
}
export function handleSummary(d) {
  const out = {};
  LEVELS.forEach((v) => {
    const n = `vu${v}`, t = d.metrics[`http_req_duration{scenario:${n}}`].values;
    out[n] = { p50: t['p(50)'], p95: t['p(95)'], p99: t['p(99)'], n: d.metrics[`http_reqs{scenario:${n}}`].values.count,
               failed: d.metrics[`http_req_failed{scenario:${n}}`].values.rate, dur: DUR };
  });
  return { stdout: 'RESULT ' + JSON.stringify(out) + '\n' };
}
