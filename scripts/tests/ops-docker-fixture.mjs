// One real child process per Docker request. Never access Docker or application data.
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

const [configPath, ...args] = process.argv.slice(2);
const config = JSON.parse(readFileSync(configPath, 'utf8'));
const command = args.at(-1);
const secret = 'fixture-private-operations-secret-thirty-two-bytes-long';

function health() {
  if (!command.includes('--max-time 5') || !command.includes('localhost:8080/actuator/health/operations')) {
    throw new Error('HTTP deadline or private health URL missing.');
  }
  const key = createHmac('sha256', secret).update('campuseats:operations-read:v1').digest('hex');
  if (!command.includes('--config -') ||
      readFileSync(0, 'utf8').trim() !== 'header = "X-Campus-Operations-Key: ' + key + '"') {
    throw new Error('Scoped operations authentication missing.');
  }
  if (config.invalidHealth) return 'unparseable';
  const jobs = {};
  for (const name of [
    'checkoutExpiry', 'channelPayments', 'platformRefunds', 'legacyRefunds', 'outbox',
    'legacyExpiry', 'deliveryOverdue', 'fulfillmentExceptions', 'externalNotifications',
    'smsReceipts', 'maintenance', 'metrics',
  ]) {
    const optional = name === 'externalNotifications' || name === 'smsReceipts';
    const enabled = name === 'metrics' || (!config.disabled && !(optional && config.notificationsDisabled));
    let status = enabled ? 'OK' : 'DISABLED';
    if (config.failedJob === name) status = 'FAILED';
    if (config.staleJob === name) status = 'STALE';
    jobs[name] = { enabled, status, lastError: 'fixture-private-detail' };
  }
  if (config.unknownJob) jobs.unknownJob = { enabled: true, status: 'OK' };
  const status = config.failedJob || config.staleJob ? 'DOWN' : 'UP';
  const details = { tasksEnabled: !config.disabled, jobs, issues: [] };
  return JSON.stringify({ status, components: { runtimeOperations: { status, details } } });
}

function query(sql) {
  if (sql.includes('SELECT COUNT(*) FROM refund_request')) {
    if (config.invalidCounts) return 'unknown';
    if (!/o\.checkout_id IS NULL.*INTERVAL 60 MINUTE.*o\.checkout_id IS NOT NULL.*s\.deadline_at<=NOW\(\)/s.test(sql) ||
        !sql.includes("s.order_id IS NULL OR s.stage<>'DELIVERING' OR s.deadline_at IS NULL")) {
      throw new Error('Delivery deadline authority or missing-stage integrity check is absent.');
    }
    return config.counts ?? Array(13).fill(0);
  }
  if (sql.includes('SELECT DISTINCT path FROM evidence')) return config.evidenceRefs;
  if (sql.includes('SELECT DISTINCT image FROM dish')) return config.productRefs;
  throw new Error('Unexpected fixture SQL.');
}

function response() {
  if (args[0] === 'inspect') return 'running healthy';
  if (args.includes('ps')) return command;
  if (!args.includes('exec')) throw new Error('Unexpected fixture command.');
  if (command === 'printf %s "$JWT_ADMIN_SECRET"') return secret;
  if (command.startsWith('curl ')) return health();
  if (command.startsWith('df -Pk')) {
    return ['Filesystem 1024-blocks Used Available Capacity Mounted', 'overlay 1073741824 0 1073741824 0% /'];
  }
  if (command.startsWith('du -sb')) return '100\t/app/uploads';
  if (command.includes('CAMPUS_UPLOAD_QUOTA_BYTES')) return '2147483648';
  if (command.includes('CAMPUS_UPLOAD_MIN_FREE_BYTES')) return '268435456';
  if (command.startsWith('set -eu')) {
    if (command.includes('2>/dev/null') || command.includes('; true')) {
      throw new Error('Scan errors must not be hidden.');
    }
    if (config.scanFailure) {
      console.error('fixture-private-path');
      process.exitCode = 7;
      return;
    }
    return config.files;
  }
  return query(readFileSync(0, 'utf8'));
}

const output = response();
if (Array.isArray(output)) {
  for (const line of output) console.log(line);
} else if (output !== undefined) {
  console.log(output);
}
