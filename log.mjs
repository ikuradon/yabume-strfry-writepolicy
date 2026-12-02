// stderr に出すログの組み立て。stderr はそのまま strfry のログ（→ Loki）に流れる。

/** @param {any} kind */
const isEphemeralKind = (kind) => 20000 <= kind && kind < 30000;

// 開示請求に備えた監査ログ（書き込み IP とイベント ID の紐付け）。
// accept と応答する一時イベント以外のイベントについて 1 行。
// 形式は固定（収集側が先頭の {"audit":"accept" で振り分ける）。キーの順序を変えないこと。
// 該当しないときは null。
/**
 * @param {any} req
 * @param {{ id?: any, action?: string, msg?: string } | null | undefined} res
 * @returns {string | null}
 */
export const auditLine = (req, res) => {
  if (res?.action !== "accept") return null;
  const event = req?.event;
  if (!event || isEphemeralKind(event.kind)) return null;
  return JSON.stringify({
    audit: "accept",
    ts: req.receivedAt,
    id: event.id,
    pubkey: event.pubkey,
    kind: event.kind,
    ip: req.sourceInfo,
    ipType: req.sourceType,
  });
};

// GeoIP の検索失敗のログ。同じ IP の繰り返しは窓（既定 1 分）ごとに最初の 1 件だけ出し、
// 抑えた件数は窓の終わりに 1 行にまとめて出す。
export const createGeoIpFailureLogger = ({
  log = console.error,
  windowMs = 60 * 1000,
} = {}) => {
  let seen = new Set();
  let suppressed = 0;
  let suppressedIps = new Set();

  const flush = () => {
    if (suppressed > 0) {
      log(
        `GeoIP lookup failed: suppressed ${suppressed} repeats from ${suppressedIps.size} IPs in the last ${windowMs / 1000}s`,
      );
    }
    seen = new Set();
    suppressed = 0;
    suppressedIps = new Set();
  };

  const timer = setInterval(flush, windowMs);
  timer.unref?.();

  /**
   * @param {string} method
   * @param {string} ipAddress
   * @param {string} message
   */
  const report = (method, ipAddress, message) => {
    if (seen.has(ipAddress)) {
      suppressed++;
      suppressedIps.add(ipAddress);
      return;
    }
    seen.add(ipAddress);
    log(`GeoIP ${method} lookup failed: ${message}`);
  };

  const stop = () => {
    clearInterval(timer);
    flush();
  };

  return { report, flush, stop };
};
