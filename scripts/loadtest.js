// k6 load test for vault-service.
//   k6 run -e TEST=read -e SEED=/path/seed.json scripts/loadtest.js
// TEST: health | write | read | mixed (ramp to 40 users) | big (ramp to 320 users)
// VUS / DUR: users and duration for the fixed tests (default 10 users, 30s)

import http from "k6/http";
import { check } from "k6";

const BASE = __ENV.BASE || "http://127.0.0.1:8000";
const TEST = __ENV.TEST || "read";
const VUS = Number(__ENV.VUS || 10);
const DUR = __ENV.DUR || "30s";
const seed = JSON.parse(open(__ENV.SEED));

const fixed = { executor: "constant-vus", vus: VUS, duration: DUR };
const ramp = {
  executor: "ramping-vus",
  startVUs: 1,
  stages: [
    { duration: "30s", target: 2 },
    { duration: "30s", target: 5 },
    { duration: "30s", target: 10 },
    { duration: "30s", target: 20 },
    { duration: "30s", target: 40 },
  ],
};

// keeps going past 40 users, to find where it breaks after the sha-256 change
const bigRamp = {
  executor: "ramping-vus",
  startVUs: 1,
  stages: [
    { duration: "30s", target: 40 },
    { duration: "30s", target: 80 },
    { duration: "30s", target: 160 },
    { duration: "30s", target: 320 },
  ],
};

export const options = {
  scenarios: { [TEST]: TEST === "mixed" ? ramp : TEST === "big" ? bigRamp : fixed },
  thresholds: {
    http_req_duration: ["p(95)<500"],
    http_req_failed: ["rate<0.01"],
  },
  summaryTrendStats: ["avg", "min", "med", "p(90)", "p(95)", "p(99)", "max"],
};

const auth = { headers: { Authorization: `Bearer ${seed.api_key}`, "Content-Type": "application/json" } };

function readOne() {
  const id = seed.token_ids[Math.floor(Math.random() * seed.token_ids.length)];
  const res = http.get(`${BASE}/token/vault/${id}`, { ...auth, tags: { op: "read" } });
  check(res, { "read 200": (r) => r.status === 200 });
}

function writeOne() {
  const body = JSON.stringify({ name: "Load Test", email: `lt${__VU}-${__ITER}@example.com`, ssn: "123-45-6789" });
  const res = http.post(`${BASE}/token/vault`, body, { ...auth, tags: { op: "write" } });
  check(res, { "write 201": (r) => r.status === 201 });
}

export default function () {
  if (TEST === "health") {
    const res = http.get(`${BASE}/healthz`);
    check(res, { "health 204": (r) => r.status === 204 });
  } else if (TEST === "write") {
    writeOne();
  } else if (TEST === "read") {
    readOne();
  } else {
    // mixed and big: 80% reads, 20% writes
    Math.random() < 0.8 ? readOne() : writeOne();
  }
}
