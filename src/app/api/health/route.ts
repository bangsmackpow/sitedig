import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { getWebConfig } from '@/shared/config';
import { APP_VERSION } from '@/shared/constants';
import { currentUser } from '@/server/auth/context';
import { workerHealth, type WorkerHealth } from '@/app/lib/worker-client';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest): Promise<NextResponse> {
  const cfg = getWebConfig();
  let worker: WorkerHealth = { ok: false };
  try {
    worker = await workerHealth();
  } catch {
    worker = { ok: false };
  }

  const isAdmin = currentUser(req)?.user.role === 'admin';
  if (cfg.deploymentMode === 'hosted' && !isAdmin) {
    return NextResponse.json({
      ok: true,
      service: 'web',
      version: APP_VERSION,
      workerOk: worker.ok,
    });
  }

  return NextResponse.json({
    ok: true,
    service: 'web',
    version: APP_VERSION,
    workerOk: worker.ok,
    workerUrl: cfg.workerUrl,
    enabledModules: [...cfg.enabledModules].sort(),
    rawEnabledModules: process.env.ENABLED_MODULES ?? '',
    email: { provider: cfg.email.provider, configured: cfg.email.configured },
    digest: { enabled: cfg.digest.enabled, hourUtc: cfg.digest.hourUtc, recipients: cfg.digest.recipients.length },
    scanHistoryRetentionDays: cfg.scanHistoryRetentionDays,
    maxSchedulesPerUser: cfg.maxSchedulesPerUser,
    worker,
  });
}
