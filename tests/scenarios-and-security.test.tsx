import { describe, expect, it, vi } from 'vitest';
import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { FormalNationalAicSchema, validateAcpsSandboxIdentifier } from '@torchlink/core-sdk';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';
import { buildBlockedHtmlSrcDoc } from '@torchlink/views';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

describe('TorchLink V2.0 · 场景切换、安全渲染与适配契约验证', () => {
  it('演练场景切换至“Sent 滞后 + 控制面失联”时浮现诚实红条、零明文逃生卡与四目录水位', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    const rail = await screen.findByLabelText('主应用导航');
    const railButtons = within(rail).getAllByRole('button');
    expect(railButtons.map((b) => b.textContent)).toEqual(['邮件', '日历', '联系人', '我的 Bot']);

    await user.click(screen.getByLabelText('切换演练场景'));
    await user.click(await screen.findByText(/Sent 目录滞后 \+ 控制面失联/));

    expect(await screen.findByText(/连接已中断 · 界面离线不代表 Bot 已停发/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '打开服务商后台逃生卡' }));
    const escapeDialog = await screen.findByRole('dialog', { name: '服务商后台应急逃生卡' });
    expect(within(escapeDialog).getByText(/零凭据明文/)).toBeInTheDocument();
    expect(within(escapeDialog).getByRole('link', { name: /前往企业邮管理后台/ })).toBeInTheDocument();
    await user.click(within(escapeDialog).getByLabelText('关闭逃生卡'));

    await user.click(screen.getByLabelText('邮箱同步状态'));
    expect(await screen.findByText('收件箱 (INBOX)')).toBeInTheDocument();
    expect(screen.getByText('已发送 (Sent)')).toBeInTheDocument();
    expect(screen.getByText('草稿箱 (Drafts)')).toBeInTheDocument();
    expect(screen.getByText('垃圾邮件 (Junk)')).toBeInTheDocument();
    expect(screen.getByText(/同步滞后 18 分钟/)).toBeInTheDocument();
  });

  it('外部 HTML 邮件强制在 sandbox="" + no-referrer 的 iframe 中渲染，剥离 meta refresh 与远程图片，展开安全详情可见三栏状态与 SHA-256', async () => {
    // E-P1-4 单元测试：剥离 <meta refresh> / <base> / <script> / <form> 且 CSP 含 base-uri/form-action
    const sanitized = buildBlockedHtmlSrcDoc(
      '<meta http-equiv="refresh" content="0;url=https://evil.example"><base href="https://evil.example"><script>alert(1)</script><form action="https://evil.example"><p>Hi</p></form><img src="https://x/p.gif" />',
    );
    expect(sanitized).not.toContain('http-equiv="refresh"');
    expect(sanitized).not.toContain('<base ');
    expect(sanitized).not.toContain('<script');
    expect(sanitized).not.toContain('<form');
    expect(sanitized).toContain("base-uri 'none'; form-action 'none';");
    expect(sanitized).toContain('已默认隐藏外部远程图片');

    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    const iframe = (await screen.findByTitle(/邮件正文-/)) as HTMLIFrameElement;
    expect(iframe.getAttribute('sandbox')).toBe('');
    expect(iframe.getAttribute('referrerpolicy')).toBe('no-referrer');
    expect(iframe.getAttribute('srcdoc')).toContain('已默认隐藏外部远程图片');
    expect(iframe.getAttribute('srcdoc')).toContain("img-src 'none'");
    expect(iframe.getAttribute('srcdoc')).not.toContain('http-equiv="refresh"');

    await user.click(screen.getByRole('button', { name: /发件身份与安全核验详情/ }));
    expect(await screen.findByText('发信时状态')).toBeInTheDocument();
    expect(screen.getByText('当前状态')).toBeInTheDocument();
    expect(screen.getByText('覆盖缺口')).toBeInTheDocument();
    expect(screen.getByText(/微信聊天、电话口头承诺与个人私邮均未自动收录/)).toBeInTheDocument();
    expect(
      screen.getByText(/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855/),
    ).toBeInTheDocument();
  });

  it('正式国标 AIC 槽位硬拦非正式 1.2.156.3088 并要求 ARSP 颁发凭证；ACPs 沙箱支持 1.2.156.3088 + CRC-16 校验', async () => {
    expect(FormalNationalAicSchema.safeParse('1.2.156.3088.9999').success).toBe(false);
    expect(FormalNationalAicSchema.safeParse('ARSP-2026-880012').success).toBe(true);

    // P0-8：ACPs 沙箱 CRC-16 校验（含正确后缀与错误后缀）
    const baseCheck = validateAcpsSandboxIdentifier('1.2.156.3088.2026.14');
    expect(baseCheck.valid).toBe(true);
    expect(baseCheck.formatType).toBe('trial_oid_1_2_156_3088');
    const withGoodCrc = validateAcpsSandboxIdentifier(`1.2.156.3088.2026.14-${baseCheck.crc16Hex}`);
    expect(withGoodCrc.valid).toBe(true);
    expect(withGoodCrc.crcMatched).toBe(true);
    const withBadCrc = validateAcpsSandboxIdentifier('1.2.156.3088.2026.14-0000');
    expect(withBadCrc.valid).toBe(false);
    expect(withBadCrc.crcMatched).toBe(false);

    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    await user.click(await screen.findByRole('button', { name: /身份编码与对外核验设置/ }));
    const aicInput = screen.getByLabelText('正式国家身份码');
    const issuerInput = screen.getByLabelText('ARSP 颁发机构');
    const credInput = screen.getByLabelText('ARSP 颁发凭证编号');

    await user.type(aicInput, '1.2.156.3088.10001');
    await user.type(issuerInput, '国家权威注册机构 ARSP-01');
    await user.type(credInput, 'CERT-ARSP-2026-0091');
    await user.click(screen.getByRole('button', { name: '校验凭证并绑定' }));

    expect(
      await screen.findByText(/非正式试验段（1\.2\.156\.3088）不可填入正式身份码槽位/),
    ).toBeInTheDocument();

    await user.clear(aicInput);
    await user.type(aicInput, 'ARSP-2026-000188');
    await user.click(screen.getByRole('button', { name: '校验凭证并绑定' }));
    expect(await screen.findByText(/已绑定：ARSP-2026-000188/)).toBeInTheDocument();
  });

  it('HttpDataAdapter 隐藏演练菜单、全程使用 HttpOnly Cookie、GET 不带 Content-Type 且零 LocalStorage Token', async () => {
    const getItemSpy = vi.spyOn(Storage.prototype, 'getItem');
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');
    const mockAdapter = new MockDataAdapter('normal_daily');

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      let body: unknown = {};
      if (url.endsWith('/session/me')) body = await mockAdapter.getSessionMe();
      else if (url.endsWith('/health/control-plane')) body = await mockAdapter.getControlPlaneHealth();
      else if (url.includes('/sync-health')) body = await mockAdapter.getMailboxSyncHealth('mbx_procurement');
      else if (url.includes('/mail/threads')) body = await mockAdapter.listMailThreads();
      else if (url.includes('/mail/drafts')) body = await mockAdapter.listDrafts();
      else if (url.endsWith('/bots')) body = await mockAdapter.listBots();
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const httpAdapter = new HttpDataAdapter({ baseUrl: '/api/v1', fetchImpl: mockFetch });
    render(<StandaloneShellApp adapter={httpAdapter} />);

    await waitFor(() => {
      expect(screen.getByText('TorchLink 炬联')).toBeInTheDocument();
    });

    expect(screen.queryByLabelText('切换演练场景')).not.toBeInTheDocument();
    expect(mockFetch).toHaveBeenCalled();
    for (const call of mockFetch.mock.calls) {
      const init = call[1] as RequestInit | undefined;
      expect(init?.credentials).toBe('include');
      // E-P1-5：无 body 的 GET 请求不发送 Content-Type: application/json
      if (!init?.body) {
        const headers = init?.headers as Record<string, string> | undefined;
        expect(headers?.['Content-Type']).toBeUndefined();
      }
    }
    expect(getItemSpy).not.toHaveBeenCalled();
    expect(setItemSpy).not.toHaveBeenCalled();

    getItemSpy.mockRestore();
    setItemSpy.mockRestore();
  });

  it('TorchlingMount 阶段二薄挂载壳剥离左 Rail、注入外部只读任务截止源且支持断连轻标', async () => {
    const adapter = new MockDataAdapter('normal_daily');
    render(
      <TorchlingMount
        adapter={adapter}
        activeApp="calendar"
        onNavigateApp={() => {}}
        milestoneSourceDisconnected
        readOnlyDeadlines={[
          {
            id: 'dl_torchling_ext',
            title: '18:00 炬灵项目评标截止',
            date: '2026-12-24',
            time: '18:00',
            timezone: 'GMT+8',
            sourceLabel: '炬灵任务系统只读注入',
            source_system: 'torchling_tasks',
            writable: false,
            immutable: true,
          },
        ]}
      />,
    );

    expect(screen.queryByLabelText('主应用导航')).not.toBeInTheDocument();
    expect(await screen.findByTestId('readonly-deadline-marker')).toHaveTextContent('18:00 截标截止');
    expect(screen.getByText('18:00 炬灵项目评标截止')).toBeInTheDocument();
    expect(screen.getByText('任务源暂未连通')).toBeInTheDocument();
  });
});
