import { z } from 'zod';

const MAX_DATA_IMAGE_URL_LEN = 700_000; // ~512KB binary base64

export const SafeHexColorSchema = z
  .string()
  .trim()
  .regex(/^#[0-9a-fA-F]{3,8}$/, '颜色值必须为合法十六进制色码（如 #1a73e8）');

export const SafeVisualImageUrlSchema = z
  .string()
  .trim()
  .max(MAX_DATA_IMAGE_URL_LEN, '图片体积过大，请上传不超过 512KB 的 PNG/JPG/WebP 图片')
  .refine((val) => {
    if (!val) return true;
    const lower = val.toLowerCase();
    if (
      lower.startsWith('javascript:') ||
      lower.startsWith('vbscript:') ||
      lower.startsWith('data:text/') ||
      lower.startsWith('data:image/svg')
    ) {
      return false;
    }
    if (val.startsWith('/') && !val.startsWith('//') && !val.includes('..')) {
      return /^\/[a-zA-Z0-9._/-]+$/.test(val);
    }
    if (lower.startsWith('https://') || lower.startsWith('http://')) {
      return true;
    }
    return /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(val);
  }, '仅支持站内路径、HTTP(S) 图片或 <=512KB 的 PNG/JPEG/WebP Base64 图片');

export const SafeVisualLinkUrlSchema = z
  .string()
  .trim()
  .max(500)
  .refine((val) => {
    if (!val) return true;
    const lower = val.toLowerCase();
    return (
      lower.startsWith('https://') ||
      lower.startsWith('http://') ||
      lower.startsWith('mailto:')
    );
  }, '链接仅支持 https://、http:// 或 mailto:，禁止 javascript: 等不安全协议');

export const VisualMailTemplatePresetSchema = z.enum([
  'radar_dark',
  'official_letter',
  'business_rfq',
]);
export type VisualMailTemplatePreset = z.infer<typeof VisualMailTemplatePresetSchema>;

const VisualHeadlineBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('headline'),
  visible: z.boolean().default(true),
  text: z.string().trim().min(1).max(200),
  subtitle: z.string().trim().max(240).optional(),
});

const VisualCalloutBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('callout'),
  visible: z.boolean().default(true),
  label: z.string().trim().max(60).optional(),
  text: z.string().trim().min(1).max(600),
  tone: z.enum(['info', 'accent', 'warn']).default('accent'),
});

const VisualKvTableBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('kv_table'),
  visible: z.boolean().default(true),
  title: z.string().trim().max(120).optional(),
  rows: z
    .array(
      z.object({
        key: z.string().trim().min(1).max(80),
        value: z.string().trim().min(1).max(400),
      }),
    )
    .min(1)
    .max(16),
});

const VisualParagraphBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('paragraph'),
  visible: z.boolean().default(true),
  text: z.string().trim().min(1).max(2000),
});

const VisualNumberedSectionBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('numbered_section'),
  visible: z.boolean().default(true),
  title: z.string().trim().min(1).max(120),
  items: z.array(z.string().trim().min(1).max(400)).min(1).max(12),
});

const VisualCtaButtonBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('cta_button'),
  visible: z.boolean().default(true),
  label: z.string().trim().min(1).max(60),
  url: SafeVisualLinkUrlSchema,
});

const VisualBotCardFooterBlockSchema = z.object({
  id: z.string().min(1).max(60),
  type: z.literal('bot_card_footer'),
  visible: z.boolean().default(true),
  botName: z.string().trim().max(80).optional(),
  botRole: z.string().trim().max(100).optional(),
  mailbox: z.string().trim().max(160).optional(),
  verifyPhone: z.string().trim().max(60).optional(),
  disclaimer: z.string().trim().max(300).optional(),
});

export const VisualMailBlockSchema = z.discriminatedUnion('type', [
  VisualHeadlineBlockSchema,
  VisualCalloutBlockSchema,
  VisualKvTableBlockSchema,
  VisualParagraphBlockSchema,
  VisualNumberedSectionBlockSchema,
  VisualCtaButtonBlockSchema,
  VisualBotCardFooterBlockSchema,
]);
export type VisualMailBlock = z.infer<typeof VisualMailBlockSchema>;

export const VisualMailTemplateDesignSchema = z
  .object({
    preset: VisualMailTemplatePresetSchema,
    themeMode: z.enum(['light', 'dark']).default('light'),
    primaryColor: SafeHexColorSchema,
    accentColor: SafeHexColorSchema,
    accentBarColors: z.array(SafeHexColorSchema).max(6).optional(),
    brandTitle: z.string().trim().min(1).max(80),
    brandSubtitle: z.string().trim().max(120).optional(),
    logoUrl: SafeVisualImageUrlSchema.optional(),
    blocks: z.array(VisualMailBlockSchema).min(1).max(20),
  })
  .strict();
export type VisualMailTemplateDesign = z.infer<typeof VisualMailTemplateDesignSchema>;

export function escapeHtmlEntities(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function interpolateVariables(text: string, variables?: Record<string, string>): string {
  if (!variables) return text;
  return text.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_match, key: string) =>
    key in variables ? String(variables[key]) : `{{${key}}}`,
  );
}

function safeRenderText(text: string, variables?: Record<string, string>): string {
  return escapeHtmlEntities(interpolateVariables(text, variables)).replace(/\r?\n/g, '<br />');
}

function sanitizeRenderableLogoSrc(url?: string): string | null {
  if (!url || !url.trim()) return null;
  const trimmed = url.trim();
  const lower = trimmed.toLowerCase();
  const isExplicitExternalOrData =
    lower.startsWith('https://') ||
    lower.startsWith('http://') ||
    /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(trimmed);
  if (!isExplicitExternalOrData) return null;
  const parsed = SafeVisualImageUrlSchema.safeParse(trimmed);
  if (!parsed.success) return null;
  return escapeHtmlEntities(parsed.data);
}

function resolveBrandMonogram(brandTitle: string): string {
  const cleaned = brandTitle.replace(/^[\s【\[「『(（]+/, '').trim();
  const chars = Array.from(cleaned);
  return chars[0] || '企';
}

function sanitizeLinkHref(url?: string): string | null {
  if (!url || !url.trim()) return null;
  const parsed = SafeVisualLinkUrlSchema.safeParse(url.trim());
  if (!parsed.success || !parsed.data) return null;
  return escapeHtmlEntities(parsed.data);
}

/**
 * Pure-function XSS-safe inline-CSS HTML email compiler.
 * Generates table-based inline-CSS HTML compatible with Tencent Exmail, Gmail, and Outlook.
 * Every text node, attribute, and interpolated variable is strictly HTML-entity escaped.
 */
export function compileVisualMailTemplateToHtml(
  designInput: VisualMailTemplateDesign,
  variables?: Record<string, string>,
): string {
  const design = VisualMailTemplateDesignSchema.parse(designInput);
  const isDark = design.themeMode === 'dark';
  const outerBg = isDark ? '#0b1220' : '#f1f5f9';
  const cardBg = isDark ? '#111827' : '#ffffff';
  const cardBorder = isDark ? '#1f2937' : '#e2e8f0';
  const textPrimary = isDark ? '#f8fafc' : '#0f172a';
  const textSecondary = isDark ? '#cbd5e1' : '#475569';
  const subtleBg = isDark ? '#1e293b' : '#f8fafc';
  const headerBg =
    design.preset === 'radar_dark'
      ? '#0f172a'
      : design.preset === 'business_rfq'
        ? design.primaryColor
        : isDark
          ? '#0f172a'
          : '#ffffff';
  const headerText =
    design.preset === 'official_letter' && !isDark ? '#0f172a' : '#ffffff';
  const headerSubText =
    design.preset === 'official_letter' && !isDark ? '#64748b' : '#cbd5e1';

  const safeLogo = sanitizeRenderableLogoSrc(design.logoUrl);
  const resolvedBrandTitle = interpolateVariables(design.brandTitle, variables);
  const brandMonogram = resolveBrandMonogram(resolvedBrandTitle);
  const badgeBg =
    design.preset === 'official_letter' && !isDark ? design.primaryColor : design.accentColor;
  const badgeBorder =
    design.preset === 'official_letter' && !isDark
      ? design.primaryColor
      : 'rgba(255,255,255,0.22)';
  const barColors =
    design.accentBarColors && design.accentBarColors.length > 0
      ? design.accentBarColors
      : [design.primaryColor, design.accentColor];
  const segmentWidth = Math.floor(100 / barColors.length);

  const accentBarHtml = `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;"><tr>${barColors
    .map(
      (c) =>
        `<td width="${segmentWidth}%" height="4" style="height:4px;line-height:4px;font-size:0;background-color:${escapeHtmlEntities(c)};">&nbsp;</td>`,
    )
    .join('')}</tr></table>`;

  const blocksHtml = design.blocks
    .filter((b) => b.visible)
    .map((block) => {
      switch (block.type) {
        case 'headline':
          return `<div style="margin:0 0 16px 0;">
            <h1 style="margin:0;font-size:20px;line-height:1.35;font-weight:700;color:${textPrimary};">${safeRenderText(block.text, variables)}</h1>
            ${
              block.subtitle
                ? `<p style="margin:6px 0 0 0;font-size:13px;line-height:1.5;color:${textSecondary};">${safeRenderText(block.subtitle, variables)}</p>`
                : ''
            }
          </div>`;

        case 'callout': {
          const calloutBorder =
            block.tone === 'warn'
              ? '#f59e0b'
              : block.tone === 'info'
                ? design.primaryColor
                : design.accentColor;
          const calloutBg =
            block.tone === 'warn'
              ? isDark
                ? '#2a1f0b'
                : '#fffbeb'
              : isDark
                ? '#172033'
                : '#f0f7ff';
          return `<div style="margin:0 0 16px 0;padding:12px 14px;border-left:4px solid ${escapeHtmlEntities(calloutBorder)};background-color:${calloutBg};border-radius:8px;">
            ${
              block.label
                ? `<div style="font-size:11px;font-weight:700;letter-spacing:0.04em;color:${escapeHtmlEntities(calloutBorder)};margin-bottom:4px;">${safeRenderText(block.label, variables)}</div>`
                : ''
            }
            <div style="font-size:13.5px;line-height:1.6;color:${textPrimary};">${safeRenderText(block.text, variables)}</div>
          </div>`;
        }

        case 'kv_table':
          return `<div style="margin:0 0 18px 0;">
            ${
              block.title
                ? `<div style="font-size:12px;font-weight:700;color:${textSecondary};margin-bottom:8px;">${safeRenderText(block.title, variables)}</div>`
                : ''
            }
            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;border:1px solid ${cardBorder};border-radius:8px;overflow:hidden;">
              ${block.rows
                .map(
                  (row, idx) => `<tr>
                    <td width="34%" style="padding:9px 12px;font-size:12.5px;font-weight:600;color:${textSecondary};background-color:${subtleBg};border-bottom:${idx < block.rows.length - 1 ? `1px solid ${cardBorder}` : 'none'};vertical-align:top;">${safeRenderText(row.key, variables)}</td>
                    <td width="66%" style="padding:9px 12px;font-size:13px;color:${textPrimary};background-color:${cardBg};border-bottom:${idx < block.rows.length - 1 ? `1px solid ${cardBorder}` : 'none'};vertical-align:top;">${safeRenderText(row.value, variables)}</td>
                  </tr>`,
                )
                .join('')}
            </table>
          </div>`;

        case 'paragraph':
          return `<p style="margin:0 0 14px 0;font-size:13.5px;line-height:1.7;color:${textPrimary};">${safeRenderText(block.text, variables)}</p>`;

        case 'numbered_section':
          return `<div style="margin:0 0 16px 0;padding:12px 14px;background-color:${subtleBg};border:1px solid ${cardBorder};border-radius:10px;">
            <div style="font-size:13px;font-weight:700;color:${textPrimary};margin-bottom:8px;">${safeRenderText(block.title, variables)}</div>
            <ol style="margin:0;padding-left:20px;font-size:13px;line-height:1.65;color:${textSecondary};">
              ${block.items.map((item) => `<li style="margin-bottom:4px;">${safeRenderText(item, variables)}</li>`).join('')}
            </ol>
          </div>`;

        case 'cta_button': {
          const safeHref = sanitizeLinkHref(interpolateVariables(block.url, variables));
          if (!safeHref) return '';
          return `<div style="margin:18px 0;">
            <a href="${safeHref}" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:10px 20px;border-radius:8px;background-color:${escapeHtmlEntities(design.primaryColor)};color:#ffffff;font-size:13px;font-weight:700;text-decoration:none;">${safeRenderText(block.label, variables)}</a>
          </div>`;
        }

        case 'bot_card_footer':
          return `<div style="margin-top:20px;padding-top:14px;border-top:1px dashed ${cardBorder};font-size:12px;line-height:1.6;color:${textSecondary};">
            <div style="font-weight:700;color:${textPrimary};">${safeRenderText(block.botName || design.brandTitle, variables)}${block.botRole ? ` · ${safeRenderText(block.botRole, variables)}` : ''}</div>
            ${block.mailbox ? `<div>独立邮箱：${safeRenderText(block.mailbox, variables)}</div>` : ''}
            ${block.verifyPhone ? `<div>独立核验总机：${safeRenderText(block.verifyPhone, variables)}</div>` : ''}
            <div style="margin-top:4px;font-size:11px;opacity:0.85;">${safeRenderText(block.disclaimer || '企业自述，未经第三方机构核验。涉及价格确认或合同承诺请通过官网总机独立复核。', variables)}</div>
          </div>`;
      }
    })
    .join('\n');

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1.0" />
  <title>${escapeHtmlEntities(interpolateVariables(design.brandTitle, variables))}</title>
</head>
<body style="margin:0;padding:20px 12px;background-color:${outerBg};font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:640px;border-collapse:collapse;background-color:${cardBg};border:1px solid ${cardBorder};border-radius:14px;overflow:hidden;">
          <tr>
            <td style="padding:18px 24px;background-color:${escapeHtmlEntities(headerBg)};">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
                <tr>
                  ${
                    safeLogo
                      ? `<td width="44" style="vertical-align:middle;padding-right:12px;"><img src="${safeLogo}" alt="" width="36" height="36" style="display:block;width:36px;height:36px;border-radius:8px;object-fit:contain;" /></td>`
                      : `<td width="44" style="vertical-align:middle;padding-right:12px;"><div style="width:36px;height:36px;border-radius:9px;background-color:${escapeHtmlEntities(badgeBg)};border:1px solid ${escapeHtmlEntities(badgeBorder)};color:#ffffff;font-size:16px;font-weight:800;line-height:34px;text-align:center;box-sizing:border-box;">${escapeHtmlEntities(brandMonogram)}</div></td>`
                  }
                  <td style="vertical-align:middle;">
                    <div style="font-size:16px;font-weight:700;color:${headerText};line-height:1.3;">${safeRenderText(design.brandTitle, variables)}</div>
                    ${
                      design.brandSubtitle
                        ? `<div style="font-size:12px;color:${headerSubText};margin-top:2px;">${safeRenderText(design.brandSubtitle, variables)}</div>`
                        : ''
                    }
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:0;">${accentBarHtml}</td>
          </tr>
          <tr>
            <td style="padding:22px 24px;">
              ${blocksHtml}
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

/**
 * Plain-text fallback compiler for email clients and ComposeDialog body sync.
 */
export function compileVisualMailTemplateToText(
  designInput: VisualMailTemplateDesign,
  variables?: Record<string, string>,
): string {
  const design = VisualMailTemplateDesignSchema.parse(designInput);
  const lines: string[] = [];
  lines.push(`【${interpolateVariables(design.brandTitle, variables)}】${design.brandSubtitle ? ` · ${interpolateVariables(design.brandSubtitle, variables)}` : ''}`);
  lines.push('');

  for (const block of design.blocks) {
    if (!block.visible) continue;
    switch (block.type) {
      case 'headline':
        lines.push(interpolateVariables(block.text, variables));
        if (block.subtitle) lines.push(interpolateVariables(block.subtitle, variables));
        lines.push('');
        break;
      case 'callout':
        lines.push(
          `${block.label ? `[${interpolateVariables(block.label, variables)}] ` : ''}${interpolateVariables(block.text, variables)}`,
        );
        lines.push('');
        break;
      case 'kv_table':
        if (block.title) lines.push(`■ ${interpolateVariables(block.title, variables)}`);
        for (const r of block.rows) {
          lines.push(`- ${interpolateVariables(r.key, variables)}：${interpolateVariables(r.value, variables)}`);
        }
        lines.push('');
        break;
      case 'paragraph':
        lines.push(interpolateVariables(block.text, variables));
        lines.push('');
        break;
      case 'numbered_section':
        lines.push(`■ ${interpolateVariables(block.title, variables)}`);
        block.items.forEach((item, idx) => {
          lines.push(`${idx + 1}. ${interpolateVariables(item, variables)}`);
        });
        lines.push('');
        break;
      case 'cta_button':
        lines.push(`${interpolateVariables(block.label, variables)}：${interpolateVariables(block.url, variables)}`);
        lines.push('');
        break;
      case 'bot_card_footer':
        lines.push('--');
        lines.push(
          `${interpolateVariables(block.botName || design.brandTitle, variables)}${block.botRole ? ` | ${interpolateVariables(block.botRole, variables)}` : ''}`,
        );
        if (block.mailbox) lines.push(`独立邮箱：${interpolateVariables(block.mailbox, variables)}`);
        if (block.verifyPhone) {
          lines.push(`独立核验总机：${interpolateVariables(block.verifyPhone, variables)}`);
        }
        lines.push(
          interpolateVariables(
            block.disclaimer || '企业自述，未经第三方机构核验。',
            variables,
          ),
        );
        break;
    }
  }

  return lines.join('\n').trim();
}

export function createRadarDarkVisualPreset(brandTitle = 'TorchLink 炬联 · 业务雷达'): VisualMailTemplateDesign {
  return {
    preset: 'radar_dark',
    themeMode: 'dark',
    primaryColor: '#1a73e8',
    accentColor: '#f97316',
    accentBarColors: ['#3b82f6', '#06b6d4', '#f97316', '#eab308'],
    brandTitle,
    brandSubtitle: '项目寻源与供应链关键动态速报',
    blocks: [
      {
        id: 'blk_hl_1',
        type: 'headline',
        visible: true,
        text: '500 kW 储能变流器寻源进度与关键指标速报',
        subtitle: '周期：本周寻源快照 · 数据来源：TorchLink 单家隔离采购工作台',
      },
      {
        id: 'blk_co_1',
        type: 'callout',
        visible: true,
        label: '核心提示',
        text: '当前已收到 2 家候选供应商修订报价，请在截标截止前完成技术参数与质保条款复核。',
        tone: 'accent',
      },
      {
        id: 'blk_kv_1',
        type: 'kv_table',
        visible: true,
        title: '项目核心明细',
        rows: [
          { key: '寻源项目编号', value: 'RFQ-2026-041' },
          { key: '标的规格', value: '500 kW 储能变流器 × 2 台' },
          { key: '质保与交付要求', value: '整机质保 ≥ 24 个月，交付周期 ≤ 6 周' },
          { key: '合规边界', value: '仅限询价澄清，任何留货/排产承诺须人工与法务双控审核' },
        ],
      },
      {
        id: 'blk_p_1',
        type: 'paragraph',
        visible: true,
        text: '烦请贵司核对上述参数要求并在回信中补充型式试验报告与含税报价明细。感谢合作！',
      },
      {
        id: 'blk_ft_1',
        type: 'bot_card_footer',
        visible: true,
        botName: '采购助手 Bot',
        botRole: '设备采购寻源协同',
        mailbox: 'rfq-01@company.example',
        verifyPhone: '021-0000-0000',
        disclaimer: '企业自述，未经第三方机构核验。本邮件不构成采购承诺或签约要约。',
      },
    ],
  };
}

export function createOfficialLetterVisualPreset(brandTitle = 'TorchLink 炬联 · 官方通知'): VisualMailTemplateDesign {
  return {
    preset: 'official_letter',
    themeMode: 'light',
    primaryColor: '#1a73e8',
    accentColor: '#0ea5e9',
    accentBarColors: ['#1a73e8', '#38bdf8'],
    brandTitle,
    brandSubtitle: '正式商务与合规事项书面通知函',
    blocks: [
      {
        id: 'blk_hl_1',
        type: 'headline',
        visible: true,
        text: '关于项目采购技术澄清与会议时间安排的正式通知',
        subtitle: '通知编号：TL-NOTICE-2026-01',
      },
      {
        id: 'blk_p_1',
        type: 'paragraph',
        visible: true,
        text: '尊敬的合作伙伴您好：\n\n为确保本次技术交流与报价评审高效有序推进，现将相关核对清单与时间节点书面通知如下：',
      },
      {
        id: 'blk_ns_1',
        type: 'numbered_section',
        visible: true,
        title: '请贵司确认的事项清单',
        items: [
          '确认最新修订版含税报价单与 24 个月整机质保条款一致；',
          '补充关键元器件品牌清单及第三方型式试验报告复印件；',
          '如原定技术交流时段有冲突，请直接回复本邮件提出备选时段。',
        ],
      },
      {
        id: 'blk_cta_1',
        type: 'cta_button',
        visible: true,
        label: '核验发件企业公开名片',
        url: 'https://www.company.example',
      },
      {
        id: 'blk_ft_1',
        type: 'bot_card_footer',
        visible: true,
        botName: '示例企业有限公司 · 采购协同中心',
        botRole: '官方通知专递',
        mailbox: 'rfq-01@company.example',
        verifyPhone: '021-0000-0000',
        disclaimer: '本页信息为企业自述，未经第三方机构核验。重大商务承诺请通过官网总机独立复核。',
      },
    ],
  };
}

export function createBusinessRfqVisualPreset(brandTitle = '示例企业有限公司'): VisualMailTemplateDesign {
  return {
    preset: 'business_rfq',
    themeMode: 'light',
    primaryColor: '#1e3a8a',
    accentColor: '#ea580c',
    accentBarColors: ['#1e3a8a', '#2563eb', '#ea580c'],
    brandTitle,
    brandSubtitle: '商务询价与经办交接专用信纸',
    blocks: [
      {
        id: 'blk_hl_1',
        type: 'headline',
        visible: true,
        text: '【询价】500 kW 储能变流器技术参数与含税报价邀请',
        subtitle: '单家隔离发件 · 严格保护贵司商业报价机密',
      },
      {
        id: 'blk_kv_1',
        type: 'kv_table',
        visible: true,
        title: '询价核心参数表',
        rows: [
          { key: '设备名称', value: '500 kW 储能变流器（PCS）' },
          { key: '预计采购数量', value: '2 台（首期试点）' },
          { key: '报价要求', value: '含 13% 增值税、交付周期、质保年限及付款条款' },
          { key: '回执截止', value: '请于截标截止前通过原线程回复' },
        ],
      },
      {
        id: 'blk_p_1',
        type: 'paragraph',
        visible: true,
        text: '您好：\n\n我司正在开展储能变流器首轮寻源，烦请贵司基于附件技术规范书提供书面报价单。本邮件仅用于商务询价与技术澄清，不构成采购承诺或签约要约，感谢配合。',
      },
      {
        id: 'blk_ft_1',
        type: 'bot_card_footer',
        visible: true,
        botName: '采购助手 Bot',
        botRole: '设备采购询价协同',
        mailbox: 'rfq-01@company.example',
        verifyPhone: '021-0000-0000',
        disclaimer: '企业自述，未经第三方机构核验。授权边界：仅限日常询价与会期协调，无权下单或签约。',
      },
    ],
  };
}

export function createVisualPresetById(
  preset: VisualMailTemplatePreset,
  brandTitle?: string,
): VisualMailTemplateDesign {
  switch (preset) {
    case 'radar_dark':
      return createRadarDarkVisualPreset(brandTitle);
    case 'official_letter':
      return createOfficialLetterVisualPreset(brandTitle);
    case 'business_rfq':
      return createBusinessRfqVisualPreset(brandTitle);
  }
}
