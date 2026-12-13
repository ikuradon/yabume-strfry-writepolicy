#!/usr/local/bin/node
// 計測の下限: 判断をせずに、すぐ応答するだけのプラグイン（NOOP_ACTION=accept|reject）。
// 本物のポリシーがどれだけ速くなっても、Writer はこれより速くはならない。
import { createInterface } from "node:readline";

const action = process.env.NOOP_ACTION === "reject" ? "reject" : "accept";
const tail =
  action === "reject"
    ? '","action":"reject","msg":"blocked: noop"}\n'
    : '","action":"accept"}\n';
createInterface({ input: process.stdin, terminal: false }).on(
  "line",
  (line) => {
    const i = line.indexOf('"id":"') + 6;
    process.stdout.write('{"id":"' + line.slice(i, i + 64) + tail);
  },
);
