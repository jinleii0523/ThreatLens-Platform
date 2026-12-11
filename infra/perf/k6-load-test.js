import http from "k6/http";
import { check, sleep } from "k6";

export const options = {
  stages: [
    { duration: "15s", target: 25 },
    { duration: "45s", target: 200 },
    { duration: "15s", target: 0 },
  ],
  thresholds: {
    http_req_duration: ["p(95)<400"],
    "http_req_duration{endpoint:search}": ["p(95)<800"],
    http_req_failed: ["rate<0.01"],
  },
};

const BASE = __ENV.API_URL || "http://localhost:8000/api/v1";

export function setup() {
  const res = http.post(
    `${BASE}/auth/login`,
    JSON.stringify({
      email: "priya.nair@threatlens.sec",
      password: "ThreatLensAnalyst!2026",
    }),
    { headers: { "Content-Type": "application/json" } }
  );
  return { token: res.json("access_token") };
}

export default function (data) {
  const headers = { Authorization: `Bearer ${data.token}` };
  const alertsRes = http.get(`${BASE}/alerts?page_size=25`, { headers });
  check(alertsRes, { "alerts status 200": (r) => r.status === 200 });

  const searchRes = http.get(`${BASE}/search?q=185.220`, {
    headers,
    tags: { endpoint: "search" },
  });
  check(searchRes, { "search status 200": (r) => r.status === 200 });

  sleep(0.5);
}
