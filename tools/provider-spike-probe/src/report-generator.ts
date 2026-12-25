import fs from 'node:fs';
import path from 'node:path';
import {
  evaluateProviderCapabilityGovernance,
  ProviderCapabilityRecordSchema,
  type CalendarCapabilitySection,
  type CapabilityAssertion,
  type EvidenceGrade,
  type ImapCapabilitySection,
  type ImipCapabilitySection,
  type InboundAuthCapabilitySection,
  type ProbeTargetKind,
  type ProviderAuthMode,
  type ProviderCapabilityRecord,
  type ProviderId,
  type RedTeamCaseResult,
  type RevocationCapabilitySection,
  type SmtpCapabilitySection,
  type SurfaceAuditEntry,
} from '@torchlink/core-sdk/provider-capability';
import { redactObject, redactSecrets } from './guardrails';

export interface BuildCapabilityRecordInput {
  provider: ProviderId;
  tier: string;
  region: string;
  authMode: ProviderAuthMode;
  runId?: string;
  testedAt?: string;
  probeVersion: string;
  targetKind: ProbeTargetKind;
  evidenceGrade: EvidenceGrade;
  assertions: CapabilityAssertion[];
  redTeamResults: RedTeamCaseResult[];
  imap: ImapCapabilitySection;
  inboundAuth: InboundAuthCapabilitySection;
  smtp: SmtpCapabilitySection;
  revocation: RevocationCapabilitySection;
  calendar: CalendarCapabilitySection;
  imip: ImipCapabilitySection;
  stopOperationExecuted?: boolean;
  secretsToRedact?: readonly string[];
  usernamesToRedact?: readonly string[];
}

export function buildValidatedCapabilityRecord(
  input: BuildCapabilityRecordInput,
): ProviderCapabilityRecord {
  const testedAt = input.testedAt ?? new Date().toISOString();
  const runId = input.runId ?? 'unknown-run';
  const dateStamp = testedAt.slice(0, 10).replace(/-/g, '');
  const profileId = `${input.provider}-${input.tier}-${input.region}-${dateStamp}`;

  // Single Source of Truth: order-independent, attribution-enforced red-team resolution + governance
  const governance = evaluateProviderCapabilityGovernance({
    imap: input.imap,
    inboundAuth: input.inboundAuth,
    smtp: input.smtp,
    revocation: input.revocation,
    calendar: input.calendar,
    imip: input.imip,
    redTeamResults: input.redTeamResults,
    expectedContext: {
      provider: input.provider,
      tier: input.tier,
      runId,
      targetKind: input.targetKind,
    },
    assertions: input.assertions,
    stopOperationExecuted: input.stopOperationExecuted ?? false,
  });

  const adjustedCalendar: CalendarCapabilitySection = {
    ...input.calendar,
    privateCalendarBlocked: governance.calendarBlocked,
    recommendedPrivateCalendarMode: governance.recommendedPrivateCalendarMode,
  };

  const adjustedInboundAuth: InboundAuthCapabilitySection = {
    ...input.inboundAuth,
    e1DomainEvidenceEligible: governance.effectiveE1DomainEvidenceEligible,
    maxDisplayLabel: governance.effectiveE1DomainEvidenceEligible
      ? '发件域已核验'
      : '暂时无法核实发件域',
    grantsRepresentativeAuthority: false,
  };

  const adjustedRevocation: RevocationCapabilitySection = {
    ...input.revocation,
    coverageMatrix: governance.resolvedCoverageMatrix,
  };

  const rawRecord: ProviderCapabilityRecord = {
    schemaVersion: '1.0.0',
    profileId,
    runId,
    provider: input.provider,
    tier: input.tier,
    region: input.region,
    authMode: input.authMode,
    testedAt,
    probeVersion: input.probeVersion,
    targetKind: input.targetKind,
    evidenceGrade: input.evidenceGrade,
    assertions: input.assertions,
    redTeamResults: governance.resolvedRedTeamResults,
    imap: input.imap,
    inboundAuth: adjustedInboundAuth,
    smtp: input.smtp,
    revocation: adjustedRevocation,
    calendar: adjustedCalendar,
    imip: input.imip,
    frontendDowngradePolicy: governance.frontendDowngradePolicy,
    admission: governance.admission,
  };

  const sanitized = redactObject(
    rawRecord,
    input.secretsToRedact ?? [],
    input.usernamesToRedact ?? [],
  );
  return ProviderCapabilityRecordSchema.parse(sanitized);
}

function decisionLabel(
  decision: ProviderCapabilityRecord['admission']['providerAdmissionDecision'],
): string {
  switch (decision) {
    case 'admit':
      return '允许放行（admit）';
    case 'readonly_manual_fallback':
      return '降级人工核对（readonly_manual_fallback：关自动代发/自动停用宣称，保留只读与人工邮箱）';
    case 'exclude':
      return '禁入首版 / 复验前禁放开（exclude：全部放行位已清零）';
  }
}

function formatSurfaceEntry(entry: SurfaceAuditEntry): string {
  if (typeof entry === 'string') return `\`${entry}\``;
  return `\`not_applicable\` (${entry.naReason})`;
}

export function renderCapabilityMarkdownReport(
  record: ProviderCapabilityRecord,
  secretsToRedact: readonly string[] = [],
  usernamesToRedact: readonly string[] = [],
): string {
  const lines: string[] = [];

  lines.push(`# TorchLink Provider Capability Spike 实测矩阵报告`);
  lines.push(``);
  lines.push(`- **Profile ID**: \`${record.profileId}\`（Run ID: \`${record.runId}\`）`);
  lines.push(
    `- **服务商 / 套餐**: \`${record.provider}\` / \`${record.tier}\`（区域：\`${record.region}\`）`,
  );
  lines.push(
    `- **目标类型**: \`${record.targetKind}\`（认证模式：\`${record.authMode}\`）`,
  );
  lines.push(
    `- **实测时间**: \`${record.testedAt}\`（探针版本：\`${record.probeVersion}\`，证据级别：\`${record.evidenceGrade}\`）`,
  );
  lines.push(`- **最终准入裁定**: **${decisionLabel(record.admission.providerAdmissionDecision)}**`);
  lines.push(
    `- **分项放行位**: 自动停用=\`${record.admission.autoStopEligible}\` ｜ 自动代发=\`${record.admission.autoSendEligible}\` ｜ 自动读权=\`${record.admission.autoReadEligible}\` ｜ 私人日历=\`${record.frontendDowngradePolicy.privateCalendarAllowed}\``,
  );
  lines.push(
    `- **停用状态文案（stopOperationExecuted=\`${record.frontendDowngradePolicy.stopOperationExecuted}\`）**: \`${record.frontendDowngradePolicy.stopBannerText}\``,
  );
  lines.push(``);

  lines.push(`## 一、6 大协议能力实测矩阵`);
  lines.push(``);
  lines.push(`| 协议维度 | 断言状态 | 关键实测结论 |`);
  lines.push(`|---|---|---|`);
  lines.push(
    `| **M1 IMAP 分目录与扩展** | \`${record.imap.status}\` | RFC 2971 ID=\`${record.imap.requiresImapIdExtension}\`, CONDSTORE=\`${record.imap.condstore}\`, QRESYNC=\`${record.imap.qresync}\`, IDLE=\`${record.imap.idle}\` (P95=${record.imap.idlePushLatencyMsP95 ?? 'n/a'}ms), 安全并发=${record.imap.safeConcurrencyLimit ?? 'n/a'} |`,
  );
  lines.push(
    `| **M2 入站认证头与 E1** | \`${record.inboundAuth.status}\` | 范围=\`${record.inboundAuth.testScope}\`, 可信边界已证=\`${record.inboundAuth.trustedBoundaryVerified}\`, 伪造头处置=\`${record.inboundAuth.forgedHeaderDisposition}\`, E1放行=\`${record.inboundAuth.e1DomainEvidenceEligible}\`, 最高展示=\`${record.inboundAuth.maxDisplayLabel}\`（不赋代表权） |`,
  );
  lines.push(
    `| **M3 SMTP / DSN / Sent** | \`${record.smtp.status}\` | SMTPUTF8=\`${record.smtp.smtpUtf8}\`, DSN=\`${record.smtp.dsnExtension}\`, Message-ID=\`${record.smtp.customMessageIdPreserved}\`, 自动归档Sent=\`${record.smtp.autoArchiveToSent}\` (${record.smtp.sentArchiveLatencyMs ?? 'n/a'}ms), 在途锁未知=\`${record.smtp.inFlightUnknownLockVerified}\` |`,
  );
  lines.push(
    `| **M4 6 通道撤权与旧连接** | \`${record.revocation.status}\` | 模式=\`${record.revocation.revokeMode}\`, 独立轮次=${record.revocation.roundsCompleted}, 去重忽略=${record.revocation.duplicateRoundObservationsIgnored}, 矩阵格=${record.revocation.coverageMatrix.length}, T0后0动作=\`${record.revocation.platformStopZeroNewActionsAfterT0}\`, 读权可撤=\`${record.revocation.canRevokeReadAccess}\`, T2-T0上界=${record.revocation.maxT2MinusT0Sec ?? 'unknown'}s |`,
  );
  lines.push(
    `| **M5 CalDAV 与私人日历零泄露** | \`${record.calendar.status}\` | CalDAV=\`${record.calendar.caldav}\`, RFC4791 free-busy=\`${record.calendar.caldavRfc4791FreeBusyQuery}\`, 泄露命中=${record.calendar.privateDetailLeakHitCount}, 阳性自检=\`${record.calendar.positiveControlDetectorVerified}\`, 推荐模式=\`${record.calendar.recommendedPrivateCalendarMode}\` |`,
  );
  lines.push(
    `| **M6 iMIP 日程邀约保留** | \`${record.imip.status}\` | MIME保留=\`${record.imip.imipMimePreserved}\`, Asia/Shanghai=\`${record.imip.tzidAsiaShanghaiPreserved}\`, SEQUENCE:1=\`${record.imip.sequenceUpdatePreserved}\`, CANCEL=\`${record.imip.cancelMethodPreserved}\` |`,
  );
  lines.push(``);

  lines.push(`### 1.1 四目录水位（INBOX / Sent / Drafts / Junk / Trash）`);
  lines.push(``);
  lines.push(`| 逻辑目录 | 服务端原名 | SPECIAL-USE | UIDVALIDITY | UIDNEXT | HIGHESTMODSEQ | 状态 |`);
  lines.push(`|---|---|---|---|---|---|---|`);
  for (const [key, folder] of Object.entries(record.imap.folderMapping)) {
    lines.push(
      `| ${key} | ${folder.rawName ?? '—'} | ${folder.specialUseTag ?? '—'} | ${folder.uidValidity ?? '—'} | ${folder.uidNext ?? '—'} | ${folder.highestModseq ?? '—'} | \`${folder.status}\` |`,
    );
  }
  lines.push(``);

  lines.push(`### 1.2 6 通道撤权与 T0/T1/T2 记账`);
  lines.push(``);
  lines.push(
    `| 通道 | 认证/方向 | API撤权 | 状态 | 仅客户端断开 | 逆序时间戳 | T2-T0 (s) | T2-T1 (s) | 证据说明 |`,
  );
  lines.push(`|---|---|---|---|---|---|---|---|---|`);
  for (const ch of Object.values(record.revocation.channels)) {
    lines.push(
      `| \`${ch.channel}\` | ${ch.authKind}/${ch.direction} | \`${ch.apiRevokeSupported}\` | \`${ch.status}\` | \`${ch.clientSideDisconnectOnly}\` | \`${ch.timestampReversed}\` | ${ch.t2MinusT0Sec ?? 'unknown'} | ${ch.t2MinusT1Sec ?? 'unknown'} | ${ch.evidenceNote} |`,
    );
  }
  lines.push(``);

  lines.push(`## 二、红队 5 组反例判定表（顺序无关合并 + 归属强校验，直接参与裁决）`);
  lines.push(``);
  lines.push(`| 反例编号 | 场景 | 三态结果 | 证据来源 | 归属/冲突 | 适用范围 | 证据编号 | 摘要 |`);
  lines.push(`|---|---|---|---|---|---|---|---|`);
  for (const rt of record.redTeamResults) {
    const flags = [
      rt.attributionMismatch ? 'ATTRIBUTION_MISMATCH' : null,
      rt.conflictDetected ? 'CONFLICT' : null,
    ]
      .filter(Boolean)
      .join(', ');
    lines.push(
      `| \`${rt.caseId}\` | ${rt.title} | \`${rt.status}\` | \`${rt.evidenceSource}\` | ${flags || 'OK'} | ${rt.applicableScope} | ${rt.evidenceRefs.join(', ')} | ${rt.summary} |`,
    );
  }
  lines.push(``);

  lines.push(`## 三、7 类 V2.0 四应用前端降级策略（用户自然中文提示 vs 内部动作约束分离）`);
  lines.push(``);
  lines.push(
    `| 能力缺口 | 是否触发 | 邮件（用户提示） | 日历（用户提示） | 联系人（用户提示） | Bot 身份（用户提示） | 内部程序约束 | 人工核对 |`,
  );
  lines.push(`|---|---|---|---|---|---|---|---|`);
  for (const gap of record.frontendDowngradePolicy.allGapPolicies) {
    const allConstraints = [
      ...gap.actionConstraints.mail,
      ...gap.actionConstraints.calendar,
      ...gap.actionConstraints.contacts,
      ...gap.actionConstraints.botIdentity,
    ];
    lines.push(
      `| ${gap.label} | ${gap.triggered ? '**触发**' : '未触发'} | ${gap.userNotice.mail} | ${gap.userNotice.calendar} | ${gap.userNotice.contacts} | ${gap.userNotice.botIdentity} | \`${allConstraints.join(', ') || 'none'}\` | ${gap.manualVerification} |`,
    );
  }
  lines.push(``);

  lines.push(`## 四、最终准入建议与治理阻断项`);
  lines.push(``);
  lines.push(`- **裁定结论**：${decisionLabel(record.admission.providerAdmissionDecision)}`);
  for (const reason of record.admission.reasons) {
    lines.push(`- ${reason}`);
  }
  if (record.admission.blockingGapsForGovernance.length > 0) {
    lines.push(``);
    lines.push(`### 治理阻断项清单`);
    for (const gap of record.admission.blockingGapsForGovernance) {
      lines.push(`- [BLOCK] ${gap}`);
    }
  }

  lines.push(``);
  lines.push(`## 五、私人日历输出面扫描覆盖清单`);
  lines.push(``);
  lines.push(`| 输出面 | 扫描状态 |`);
  lines.push(`|---|---|`);
  for (const [surface, entry] of Object.entries(record.calendar.surfaceCoverage)) {
    lines.push(`| \`${surface}\` | ${formatSurfaceEntry(entry)} |`);
  }

  lines.push(``);
  lines.push(`## 六、iMIP 人工客户端核查清单`);
  lines.push(``);
  lines.push(`| 客户端 | 核查状态 | 核查重点 |`);
  lines.push(`|---|---|---|`);
  for (const item of record.imip.clientReplyMatrixManualChecklist) {
    lines.push(`| ${item.client} | \`${item.status}\` | ${item.note} |`);
  }

  const rawMd = lines.join('\n') + '\n';
  return redactSecrets(rawMd, secretsToRedact, usernamesToRedact);
}

export function writeCapabilityArtifacts(params: {
  outDir: string;
  record: ProviderCapabilityRecord;
  batchLabel?: string;
  secretsToRedact?: readonly string[];
  usernamesToRedact?: readonly string[];
  localSuffix?: boolean;
}): { jsonPath: string; mdPath: string } {
  const {
    outDir,
    record,
    batchLabel,
    secretsToRedact = [],
    usernamesToRedact = [],
    localSuffix = false,
  } = params;
  fs.mkdirSync(outDir, { recursive: true });

  const tsSlug = record.testedAt.replace(/[:.]/g, '').replace(/-/g, '').slice(0, 15);
  const safeTier = record.tier.replace(/[^a-zA-Z0-9_-]/g, '_');
  const safeBatch = batchLabel ? `-${batchLabel.replace(/[^a-zA-Z0-9_-]/g, '_')}` : '';
  const baseName = `${record.provider}-${safeTier}${safeBatch}-${tsSlug}`;
  const jsonFile = localSuffix
    ? `${baseName}.capability.local.json`
    : `${baseName}.capability.json`;
  const mdFile = localSuffix ? `${baseName}.local.report.md` : `${baseName}.report.md`;

  const jsonPath = path.resolve(outDir, jsonFile);
  const mdPath = path.resolve(outDir, mdFile);

  const sanitizedJson = redactSecrets(
    JSON.stringify(record, null, 2) + '\n',
    secretsToRedact,
    usernamesToRedact,
  );
  const sanitizedMd = renderCapabilityMarkdownReport(
    record,
    secretsToRedact,
    usernamesToRedact,
  );

  fs.writeFileSync(jsonPath, sanitizedJson, 'utf8');
  fs.writeFileSync(mdPath, sanitizedMd, 'utf8');

  return { jsonPath, mdPath };
}
