import type { FastifyInstance } from 'fastify';
import {
  buildBusinessCardCanvasPreset,
  BusinessCardCanvasSchema,
  compileVisualMailTemplateToHtml,
  compileVisualMailTemplateToText,
  createVisualPresetById,
  GenerateBusinessCardsRequestSchema,
  GenerateBusinessCardsResponseSchema,
  GenerateMailTemplateRequestSchema,
  GenerateMailTemplateResponseSchema,
  VisualMailTemplateDesignSchema,
  type BusinessCardCandidate,
  type BusinessCardPreset,
  type GenerateBusinessCardsRequest,
  type GenerateMailTemplateRequest,
  type MailTemplateCategory,
  type VisualMailTemplateDesign,
  type VisualMailTemplatePreset,
} from '@torchlink/core-sdk';
import {
  authenticateRequest,
  forbidOpsAdminSensitiveRead,
  type SecurityOptions,
} from '../auth/security';
import type { BffStore } from '../store/types';

export interface AiRouteDeps {
  store: BffStore;
  security: SecurityOptions;
  fetchImpl?: typeof fetch;
}

interface LlmConfig {
  baseUrl: string;
  apiKey: string;
  model: string;
}

function resolveLlmConfig(): LlmConfig | null {
  const apiKey = process.env.TORCHLINK_AI_API_KEY?.trim();
  if (!apiKey) return null;
  const rawBaseUrl = (
    process.env.TORCHLINK_AI_BASE_URL?.trim() || 'https://api.deepseek.com/v1'
  ).replace(/\/$/, '');
  // P1-5: Strictly allow only http: / https: protocols for outbound LLM base URL
  try {
    const parsedUrl = new URL(rawBaseUrl);
    if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
      return null;
    }
  } catch {
    return null;
  }
  const model = process.env.TORCHLINK_AI_MODEL?.trim() || 'deepseek-chat';
  return { baseUrl: rawBaseUrl, apiKey, model };
}

async function callOpenAiCompatibleJson(
  cfg: LlmConfig,
  systemPrompt: string,
  userPrompt: string,
  fetchImpl: typeof fetch,
): Promise<unknown | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetchImpl(`${cfg.baseUrl}/chat/completions`, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${cfg.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: cfg.model,
        temperature: 0.4,
        response_format: { type: 'json_object' },
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userPrompt },
        ],
      }),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const raw = data.choices?.[0]?.message?.content?.trim();
    if (!raw) return null;
    const cleaned = raw.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '');
    return JSON.parse(cleaned);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function detectPromptAccentPalette(prompt: string): {
  primaryColor: string;
  accentColor: string;
  accentBarColors: string[];
} {
  const lower = prompt.toLowerCase();
  if (/橙|火|暖|活力|orange|flame|amber/.test(lower)) {
    return {
      primaryColor: '#ea580c',
      accentColor: '#f59e0b',
      accentBarColors: ['#ea580c', '#f97316', '#f59e0b', '#fbbf24'],
    };
  }
  if (/绿|环保|新能源|光伏|emerald|green|eco/.test(lower)) {
    return {
      primaryColor: '#047857',
      accentColor: '#10b981',
      accentBarColors: ['#047857', '#10b981', '#06b6d4'],
    };
  }
  if (/紫|高端|尊享|purple|violet/.test(lower)) {
    return {
      primaryColor: '#5b21b6',
      accentColor: '#8b5cf6',
      accentBarColors: ['#5b21b6', '#7c3aed', '#06b6d4'],
    };
  }
  if (/红|紧急|预警|告警|red|alert|urgent/.test(lower)) {
    return {
      primaryColor: '#b91c1c',
      accentColor: '#f97316',
      accentBarColors: ['#b91c1c', '#ef4444', '#f97316'],
    };
  }
  return {
    primaryColor: '#1a73e8',
    accentColor: '#f97316',
    accentBarColors: ['#1a73e8', '#06b6d4', '#f97316'],
  };
}

function buildBuiltinVisualMailTemplate(
  req: GenerateMailTemplateRequest,
  orgName: string,
  verifyPhone: string,
  defaultBotMailbox: string,
): {
  name: string;
  category: MailTemplateCategory;
  subjectTemplate: string;
  visualDesign: VisualMailTemplateDesign;
} {
  const prompt = req.prompt.trim();
  const lower = prompt.toLowerCase();

  const preset: VisualMailTemplatePreset =
    req.preferredPreset ??
    (/雷达|暗黑|深色|日报|周报|速报|radar|dark|digest/.test(lower)
      ? 'radar_dark'
      : /正式|通知|函|公告|审批|合规|official|notice|letter/.test(lower)
        ? 'official_letter'
        : 'business_rfq');

  const category: MailTemplateCategory =
    req.category ??
    (/改期|会议|日程|reschedule|meeting/.test(lower)
      ? 'reschedule'
      : /交接|换岗|停用|handover/.test(lower)
        ? 'handover'
        : /澄清|技术|参数|clarif/.test(lower)
          ? 'clarification'
          : /婉拒|拒绝|合规|decline/.test(lower)
            ? 'compliance_decline'
            : /询价|报价|采购|rfq|quote/.test(lower)
              ? 'rfq'
              : 'general');

  const palette = detectPromptAccentPalette(prompt);
  const themeMode: 'light' | 'dark' =
    req.themeMode ?? (/深色|暗黑|黑金|dark|night/.test(lower) || preset === 'radar_dark' ? 'dark' : 'light');

  const brandTitle = req.brandTitle?.trim() || orgName || 'TorchLink 炬联';
  const base = createVisualPresetById(preset, brandTitle);
  const shortTopic = prompt.replace(/^帮我生成(一个|一份)?/, '').slice(0, 36);

  const design: VisualMailTemplateDesign = {
    ...base,
    preset,
    themeMode,
    primaryColor: palette.primaryColor,
    accentColor: palette.accentColor,
    accentBarColors: palette.accentBarColors,
    brandTitle,
    brandSubtitle:
      preset === 'radar_dark'
        ? '智能业务雷达 · 结构化速报模板'
        : preset === 'official_letter'
          ? '官方书面通知专用信纸'
          : '企业商务协同与询价专用信纸',
    logoUrl: undefined,
    blocks: base.blocks.map((blk) => {
      if (blk.type === 'headline') {
        return {
          ...blk,
          text: shortTopic.length >= 4 ? `关于「${shortTopic}」的正式商务沟通` : blk.text,
          subtitle: `由 ${brandTitle} 视觉模板工作室生成 · 支持多客户端内联渲染`,
        };
      }
      if (blk.type === 'callout') {
        return {
          ...blk,
          text: `本次沟通主题聚焦：${prompt.slice(0, 180)}。请核对以下关键明细并直接回复本线程。`,
        };
      }
      if (blk.type === 'bot_card_footer') {
        return {
          ...blk,
          botName: `${brandTitle} · 业务协同 Bot`,
          mailbox: defaultBotMailbox,
          verifyPhone,
        };
      }
      return blk;
    }),
  };

  const name = shortTopic.length >= 2 ? `${shortTopic.slice(0, 22)}模板` : 'AI 视觉商务模板';
  const subjectTemplate =
    preset === 'radar_dark'
      ? `【业务速报】${shortTopic || '项目核心动态与指标更新'}`
      : preset === 'official_letter'
        ? `【正式通知】${shortTopic || '商务协同事项书面通知'}`
        : `【商务询价】${shortTopic || '技术参数与含税报价邀请'}`;

  return {
    name,
    category,
    subjectTemplate,
    visualDesign: VisualMailTemplateDesignSchema.parse(design),
  };
}

function buildBuiltinBusinessCardCandidates(
  req: GenerateBusinessCardsRequest,
): BusinessCardCandidate[] {
  const lower = req.prompt.toLowerCase();
  const palette = detectPromptAccentPalette(req.prompt);
  const seed = {
    displayName: req.displayName,
    roleTitle: req.roleTitle,
    orgName: req.orgName,
    mailbox: req.mailbox || 'rfq-01@company.example',
    verifyPhone: req.verifyPhone,
    website: req.website?.trim() || 'https://www.company.example',
    boundarySummary:
      req.boundarySummary || '仅限日常商务询价与日程协调，无权单方作出采购承诺或签约',
    logoUrl: req.logoUrl?.trim() || undefined,
  };

  const orderedPresets: Array<{ preset: BusinessCardPreset; title: string; styleTag: string }> =
    /暗黑|深色|黑金|科技|dark|tech/.test(lower)
      ? [
          { preset: 'tech_dark', title: '暗夜科技旗舰版', styleTag: '深色高对比 · 强调科技感' },
          { preset: 'brand_gradient', title: '品牌深蓝渐变版', styleTag: '渐变质感 · 强品牌记忆' },
          { preset: 'classic_split', title: '经典双栏商务版', styleTag: '左深右白 · 高信息密度' },
        ]
      : /渐变|现代|炫酷|gradient|modern/.test(lower)
        ? [
            { preset: 'brand_gradient', title: '品牌渐变先锋版', styleTag: '渐变主视觉 · 品牌识别强' },
            { preset: 'minimal_white', title: '极简白瓷商务版', styleTag: '清爽留白 · 经典正式' },
            { preset: 'tech_dark', title: '曜石深色专业版', styleTag: '沉稳深灰 · 高端商务' },
          ]
        : [
            { preset: 'minimal_white', title: '极简留白官方版', styleTag: '经典白底 · 清晰克制' },
            { preset: 'tech_dark', title: '深空科技旗舰版', styleTag: '暗黑高对比 · 现代感' },
            { preset: 'classic_split', title: '双栏品牌名片版', styleTag: '左品牌栏 + 右联系信息' },
          ];

  return orderedPresets.map((item, idx) => {
    const base = buildBusinessCardCanvasPreset(item.preset, seed);
    const customized = BusinessCardCanvasSchema.parse({
      ...base,
      accentColor: idx === 0 ? palette.accentColor : base.accentColor,
      accentBarColor: palette.primaryColor,
    });
    return {
      id: `cand_${item.preset}_${idx + 1}`,
      title: item.title,
      styleTag: item.styleTag,
      canvas: customized,
    };
  });
}

export function registerAiRoutes(app: FastifyInstance, deps: AiRouteDeps): void {
  const { store, security } = deps;
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch.bind(globalThis);

  // POST /api/v1/ai/generate-mail-template (ops_admin strictly 403)
  app.post('/api/v1/ai/generate-mail-template', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, 'AI 邮件模板生成')) return;

    const parsed = GenerateMailTemplateRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || 'AI 邮件模板生成参数无效',
      });
    }

    const req = parsed.data;
    const profile = await store.getEnterpriseProfile(
      auth.scope.tenantId,
      auth.scope.legalEntityId,
    );
    const bots = await store.listBots(auth.scope);
    const activeBotMailbox =
      bots.find((b) => b.record.status === 'active')?.record.mailbox ||
      `rfq-01@${profile.botSubdomain}`;

    const builtin = buildBuiltinVisualMailTemplate(
      req,
      profile.orgName,
      profile.independentVerifyPhone,
      activeBotMailbox,
    );

    let engineSource: 'llm' | 'builtin_engine' = 'builtin_engine';
    let finalName = builtin.name;
    let finalCategory = builtin.category;
    let finalSubject = builtin.subjectTemplate;
    let finalDesign = builtin.visualDesign;

    const llmCfg = resolveLlmConfig();
    if (llmCfg) {
      const llmJson = await callOpenAiCompatibleJson(
        llmCfg,
        'You design safe structured corporate email templates as JSON. Return JSON with keys: name, category (one of rfq|clarification|reschedule|handover|compliance_decline|general), subjectTemplate, visualDesign (preset: radar_dark|official_letter|business_rfq, themeMode: light|dark, primaryColor: #hex, accentColor: #hex, brandTitle, brandSubtitle, blocks: array of headline|callout|kv_table|paragraph|numbered_section|cta_button|bot_card_footer). Never output HTML scripts or javascript URLs.',
        `企业名称：${profile.orgName}；独立核验电话：${profile.independentVerifyPhone}；需求描述：${req.prompt}`,
        fetchImpl,
      );
      if (llmJson && typeof llmJson === 'object') {
        const obj = llmJson as Record<string, unknown>;
        const designCheck = VisualMailTemplateDesignSchema.safeParse(obj.visualDesign);
        if (designCheck.success) {
          engineSource = 'llm';
          // P1-5: Strictly strip any LLM-returned logoUrl (NEVER accept arbitrary external tracking pixels from LLM)
          finalDesign = {
            ...designCheck.data,
            logoUrl: undefined,
          };
          if (typeof obj.name === 'string' && obj.name.trim()) {
            finalName = obj.name.trim().slice(0, 80);
          }
          if (typeof obj.subjectTemplate === 'string' && obj.subjectTemplate.trim()) {
            finalSubject = obj.subjectTemplate.trim().slice(0, 200);
          }
          if (
            typeof obj.category === 'string' &&
            ['rfq', 'clarification', 'reschedule', 'handover', 'compliance_decline', 'general'].includes(
              obj.category,
            )
          ) {
            finalCategory = obj.category as MailTemplateCategory;
          }
        }
      }
    }

    const compiledHtml = compileVisualMailTemplateToHtml(finalDesign);
    const bodyTemplate = compileVisualMailTemplateToText(finalDesign);

    return reply.code(200).send(
      GenerateMailTemplateResponseSchema.parse({
        engineSource,
        name: finalName,
        category: finalCategory,
        subjectTemplate: finalSubject,
        bodyTemplate,
        visualDesign: finalDesign,
        compiledHtml,
      }),
    );
  });

  // POST /api/v1/ai/generate-business-cards (ops_admin strictly 403)
  app.post('/api/v1/ai/generate-business-cards', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, 'AI 电子名片设计生成')) return;

    const parsed = GenerateBusinessCardsRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || 'AI 电子名片生成参数无效',
      });
    }

    const req = parsed.data;
    const anchoredLogoUrl = req.logoUrl?.trim() || undefined;
    let engineSource: 'llm' | 'builtin_engine' = 'builtin_engine';
    let candidates: BusinessCardCandidate[];
    try {
      candidates = buildBuiltinBusinessCardCandidates(req);
    } catch (err) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: err instanceof Error ? err.message : 'AI 电子名片生成参数无效',
      });
    }

    const llmCfg = resolveLlmConfig();
    if (llmCfg) {
      const llmJson = await callOpenAiCompatibleJson(
        llmCfg,
        'You design 3 differentiated 900x540 corporate business card layouts as JSON. Return JSON with key "candidates": array of exactly 3 items, each with { id, title, styleTag, canvas } conforming to 900x540 business card schema (preset: minimal_white|tech_dark|brand_gradient|classic_split, backgroundColor, accentColor, showQrCode, complianceFootnote, elements). Never output scripts.',
        `主体类型：${req.targetType}；企业：${req.orgName}；名称：${req.displayName}；头衔：${req.roleTitle}；邮箱：${req.mailbox || ''}；核验电话：${req.verifyPhone}；风格需求：${req.prompt}`,
        fetchImpl,
      );
      if (llmJson && typeof llmJson === 'object') {
        const rawCandidates = (llmJson as { candidates?: unknown }).candidates;
        const validated = GenerateBusinessCardsResponseSchema.safeParse({
          engineSource: 'llm',
          candidates: rawCandidates,
        });
        if (validated.success) {
          engineSource = 'llm';
          // P1-5: Strictly anchor every candidate logoUrl to validated request logoUrl or in-app default
          candidates = validated.data.candidates.map((cand) => ({
            ...cand,
            canvas: {
              ...cand.canvas,
              logoUrl: anchoredLogoUrl,
            },
          }));
        }
      }
    }

    return reply.code(200).send(
      GenerateBusinessCardsResponseSchema.parse({
        engineSource,
        candidates,
      }),
    );
  });
}
