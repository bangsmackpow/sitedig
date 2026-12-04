import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createJobSchema } from '../shared/schemas';
import { APP_NAME, APP_VERSION } from '../shared/constants';
import { getWorkerConfig } from '../shared/config';
import { createLogger } from '../shared/logger';
import { MODULE_DEFINITIONS, ALL_MODULES } from '../shared/modules';
import type { CustomScanOptions, Job, JobStatus, ModuleId, PublicJobView, ScanProfile } from '../shared/types';
import { JobNotFoundError, ModuleNotEnabledError, QueueFullError, ScannerService, TargetRejectedError } from './scanner';

const MAX_BODY_BYTES = 256 * 1024;

function publicJobView(job: Job): PublicJobView {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  if (job.report) {
    for (const f of job.report.findings) {
      counts[f.severity] += 1;
    }
  }
  return {
    id: job.id,
    status: job.status as JobStatus,
    profile: job.profile,
    target: job.target.display,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    error: job.error,
    hasArtifacts: job.status === 'completed' && job.artifacts !== null,
    summaryCounts: job.report ? counts : null,
    progress: job.progress ?? null,
  };
}

export function startWorkerServer(opts: { config: ReturnType<typeof getWorkerConfig>; service: ScannerService }): http.Server {
  const { config, service } = opts;
  const log = createLogger({ LOG_LEVEL: config.logLevel });

  function isAuthorized(req: IncomingMessage): boolean {
    // Fail closed: without a configured token every non-health endpoint is off.
    if (!config.serviceToken) return false;
    const header = req.headers.authorization ?? '';
    const expected = `Bearer ${config.serviceToken}`;
    const a = Buffer.from(header);
    const b = Buffer.from(expected);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  function sendJson(res: ServerResponse, status: number, body: unknown): void {
    const payload = JSON.stringify(body);
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(payload) });
    res.end(payload);
  }

  function sendError(res: ServerResponse, status: number, message: string, code: string): void {
    sendJson(res, status, { error: { code, message } });
  }

  function readBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolvePromise, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          reject(new Error('Request body too large.'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolvePromise(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  async function handleJobCreate(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let raw: string;
    try {
      raw = await readBody(req);
    } catch {
      sendError(res, 413, 'Request body too large.', 'body_too_large');
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      sendError(res, 400, 'Invalid JSON body.', 'invalid_json');
      return;
    }
    const result = createJobSchema.safeParse(parsed);
    if (!result.success) {
      sendError(res, 400, result.error.issues[0]?.message ?? 'Invalid scan request.', 'validation_error');
      return;
    }
    const input = result.data;
    try {
      const job = await service.createJob({
        target: input.target,
        profile: input.profile as ScanProfile,
        custom: input.custom as CustomScanOptions | undefined,
        modules: input.modules as ModuleId[] | undefined,
        userId: input.userId,
      });
      log.info('job_accepted', { jobId: job.id, profile: job.profile, host: job.target.host });
      sendJson(res, 201, { jobId: job.id, status: job.status });
    } catch (e) {
      if (e instanceof QueueFullError) {
        sendError(res, 409, e.message, 'queue_full');
      } else if (e instanceof TargetRejectedError) {
        sendError(res, 422, e.message, 'target_rejected');
      } else if (e instanceof ModuleNotEnabledError) {
        sendError(res, 403, e.message, 'module_not_enabled');
      } else {
        log.error('job_create_failed', { error: (e as Error).message });
        sendError(res, 500, 'Failed to create scan.', 'internal');
      }
    }
  }

  function handleJobStatus(req: IncomingMessage, res: ServerResponse, jobId: string): void {
    const job = service.getJob(jobId);
    if (!job) {
      sendError(res, 404, 'Scan not found. The worker may have restarted since the scan was created.', 'job_not_found');
      return;
    }
    sendJson(res, 200, { job: publicJobView(job) });
  }

  function handleJobCancel(res: ServerResponse, jobId: string): void {
    try {
      const job = service.cancelJob(jobId);
      sendJson(res, 200, { job: publicJobView(job) });
    } catch (e) {
      if (e instanceof JobNotFoundError) {
        sendError(res, 404, e.message, 'job_not_found');
      } else {
        sendError(res, 500, 'Failed to cancel scan.', 'internal');
      }
    }
  }

  function handleJobReport(res: ServerResponse, jobId: string): void {
    const report = service.getReport(jobId);
    if (!report) {
      sendError(res, 410, 'The report is no longer available. Reports expire after the artifact retention window.', 'report_expired');
      return;
    }
    res.setHeader('cache-control', 'no-store');
    sendJson(res, 200, { report: report.report, expiresAt: report.expiresAt });
  }

  function handleArtifactDownload(res: ServerResponse, jobId: string, format: string): void {
    if (format !== 'markdown' && format !== 'pdf') {
      sendError(res, 400, 'Unsupported artifact format.', 'bad_format');
      return;
    }
    const job = service.getJob(jobId);
    if (!job) {
      sendError(res, 404, 'Scan not found.', 'job_not_found');
      return;
    }
    if (job.status === 'completed' && !service.getReport(jobId)) {
      sendError(res, 410, 'The report artifact is no longer available. Reports expire after the retention window.', 'report_expired');
      return;
    }
    const filePath = service.getArtifactPath(job, format);
    if (!filePath || !fs.existsSync(filePath)) {
      sendError(res, 409, 'Scan has not completed or has no downloadable report.', 'no_artifacts');
      return;
    }

    const mime = format === 'pdf' ? 'application/pdf' : 'text/markdown; charset=utf-8';
    const safeJobId = jobId.replace(/[^a-zA-Z0-9-]/g, '');
    const filename = format === 'pdf' ? `sitedig-report-${safeJobId}.pdf` : `sitedig-report-${safeJobId}.md`;

    res.writeHead(200, {
      'content-type': mime,
      'content-disposition': `attachment; filename="${filename}"`,
      'x-robots-tag': 'noindex',
    });

    const stream = fs.createReadStream(filePath);
    stream.on('error', () => {
      // Headers already sent; just abort the connection.
      res.destroy();
    });
    stream.pipe(res);
    res.on('finish', () => {
      log.info('artifact_delivered', { jobId: safeJobId, format });
    });
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    const method = req.method ?? 'GET';
    const segments = url.pathname.split('/').filter(Boolean);

    if (url.pathname === '/health' && method === 'GET') {
      sendJson(res, 200, {
        ok: true,
        service: 'worker',
        app: APP_NAME,
        version: APP_VERSION,
        enabledModules: [...config.enabledModules].sort(),
      });
      return;
    }

    if (!isAuthorized(req)) {
      sendError(res, 401, 'Unauthorized.', 'unauthorized');
      return;
    }

    try {
      if (url.pathname === '/jobs' && method === 'POST') {
        await handleJobCreate(req, res);
        return;
      }
      if (url.pathname === '/modules' && method === 'GET') {
        sendJson(res, 200, {
          modules: ALL_MODULES.map((id) => ({ ...MODULE_DEFINITIONS[id], enabled: config.enabledModules.has(id as ModuleId) })),
        });
        return;
      }
      if (segments.length === 2 && segments[0] === 'jobs' && method === 'GET') {
        handleJobStatus(req, res, segments[1]);
        return;
      }
      if (segments.length === 3 && segments[0] === 'jobs' && segments[2] === 'cancel' && method === 'POST') {
        handleJobCancel(res, segments[1]);
        return;
      }
      if (segments.length === 3 && segments[0] === 'jobs' && segments[2] === 'report' && method === 'GET') {
        handleJobReport(res, segments[1]);
        return;
      }
      if (segments.length === 4 && segments[0] === 'jobs' && segments[2] === 'artifacts' && method === 'GET') {
        handleArtifactDownload(res, segments[1], segments[3]);
        return;
      }
      sendError(res, 404, 'Not found.', 'not_found');
    } catch (e) {
      log.error('request_error', { error: (e as Error).message });
      sendError(res, 500, 'Internal server error.', 'internal');
    }
  });

  return server;
}

export function main(): void {
  // Local dev convenience: the worker is a plain Node process (Next.js loads
  // .env for the web service only), so load .env when present to keep both
  // services on the same configuration. Never overrides existing env vars, and
  // is a no-op in the container where env comes from Compose.
  try {
    process.loadEnvFile?.();
  } catch {
    // no .env file present — ignore
  }
  const config = getWorkerConfig();
  const log = createLogger({ LOG_LEVEL: config.logLevel });
  process.on('unhandledRejection', (reason) => {
    log.error('unhandled_rejection', { error: reason instanceof Error ? reason.message : String(reason) });
  });
  process.on('uncaughtException', (error) => {
    log.error('uncaught_exception', { error: error.message });
    process.exit(1);
  });
  if (!config.serviceToken || config.serviceToken.length < 32) {
    log.error('scan_service_token_required', { reason: 'Set SCAN_SERVICE_TOKEN to a long random value (at least 32 characters).' });
    process.exit(1);
  }
  if (config.allowInternalTargets && process.env.NODE_ENV === 'production') {
    log.error('allow_internal_targets_forbidden', { reason: 'ALLOW_INTERNAL_TARGETS must be false in production.' });
    process.exit(1);
  }
  const service = new ScannerService(config, log);
  service.start();
  const server = startWorkerServer({ config, service });
  server.listen(config.port, '0.0.0.0', () => {
    log.info('worker_listening', {
      port: config.port,
      version: APP_VERSION,
      enabledModules: [...config.enabledModules].sort(),
      rawEnabledModules: process.env.ENABLED_MODULES ?? '',
    });
  });

  const shutdown = async () => {
    log.info('worker_shutting_down', {});
    await service.stop(10_000);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5_000).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

if (require.main === module) {
  main();
}
