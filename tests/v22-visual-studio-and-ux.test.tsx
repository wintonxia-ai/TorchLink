import { describe, expect, it, vi } from 'vitest';
import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

describe('TorchLink V2.2 前端完整升级闭环测试（视觉工作室 · 真名片 · X.509 握手 · 内部转发 · 人带多 Bot 日历）', () => {
  it('品牌火焰 Logo、导航改名「我的 Bot」、移除左下角协作 Bot 卡片与开源 ACPs CRC-16 沙箱区', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    // 1. New 3D transparent flame Logo image (no white/rounded box frame) & renamed nav "我的 Bot"
    const logoImg = (await screen.findByAltText('TorchLink 炬联')) as HTMLImageElement;
    expect(logoImg.getAttribute('src')).toBe('/torchling-icon-3d-512.png');
    expect(logoImg.className).not.toContain('rounded-');
    expect(logoImg.className).not.toContain('shadow-sm');
    expect(logoImg.className).not.toContain('bg-white');
    expect(screen.queryByText('邮件 · 日历 · 联系人 · 我的 Bot')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: '我的 Bot' })).toBeInTheDocument();

    // 2. Bottom-left "当前协作 Bot" card is completely removed from MailApp
    expect(screen.queryByText('当前协作 Bot')).not.toBeInTheDocument();
    const mailNav = screen.getByRole('navigation', { name: '邮件目录' });
    expect(within(mailNav).queryByRole('button', { name: '人工接管' })).not.toBeInTheDocument();

    // 3. Switch to "我的 Bot": single "申请新 Bot" on left sidebar ONLY (no duplicate on enterprise card),
    // enterprise card has ONLY 1 button ("企业名片"), Bot top bar has NO "查看对外核验页", and ZERO CRC-16 sandbox section!
    await user.click(screen.getByRole('button', { name: '我的 Bot' }));
    const applyButtons = await screen.findAllByRole('button', { name: '申请新 Bot' });
    expect(applyButtons).toHaveLength(1);
    expect(screen.queryByText(/\+ \+/)).not.toBeInTheDocument();

    const entCard = screen.getByLabelText('企业对外身份介绍');
    expect(within(entCard).getAllByRole('button')).toHaveLength(1);
    expect(within(entCard).getByRole('button', { name: '企业名片' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '查看对外核验页' })).not.toBeInTheDocument();

    const botCardSection = screen.getByLabelText('电子名片与签名档');
    expect(within(botCardSection).getAllByRole('button')).toHaveLength(1);
    expect(within(botCardSection).getByRole('button', { name: '编辑电子名片' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /身份编码与对外核验设置/ }));
    expect(screen.queryByText(/开源 ACPs 沙箱区/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/ACPs 沙箱编码/)).not.toBeInTheDocument();
    expect(screen.getByLabelText('正式国家身份码')).toBeInTheDocument();
  });

  it('品牌化 HTML 邮件模板工作室：AI 一键生成版式 + 3 套预设 + 安全沙箱 iframe 预览 + ComposeDialog 视觉信纸预览', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="mail" />);

    await user.click(await screen.findByRole('button', { name: '邮件模板' }));
    const studioDialog = await screen.findByRole('dialog');
    expect(within(studioDialog).getByText('品牌化 HTML 邮件模板工作室')).toBeInTheDocument();

    // AI one-click generate
    const promptInput = within(studioDialog).getByLabelText('AI 邮件版式提示词');
    await user.type(promptInput, '深色科技风项目雷达周报卡片');
    await user.click(within(studioDialog).getByRole('button', { name: 'AI 一键生成版式' }));

    expect(await within(studioDialog).findByTestId('ai-template-engine-source')).toHaveTextContent(
      '内置语义设计引擎',
    );

    // Sandboxed iframe preview MUST enforce sandbox="" and no-referrer
    const iframe = within(studioDialog).getByTitle('邮件视觉模板安全沙箱预览') as HTMLIFrameElement;
    expect(iframe.getAttribute('sandbox')).toBe('');
    expect(iframe.getAttribute('referrerpolicy')).toBe('no-referrer');
    expect(iframe.getAttribute('srcdoc')).not.toContain('<script');

    // Switch preset & save new visual template
    await user.click(within(studioDialog).getByRole('button', { name: '官方正式通知函' }));
    const nameInput = within(studioDialog).getByLabelText('模板名称') as HTMLInputElement;
    await user.clear(nameInput);
    await user.type(nameInput, 'V2.2 品牌正式通告函');
    await user.click(within(studioDialog).getByRole('button', { name: '保存模板' }));
    expect(await within(studioDialog).findByText('V2.2 品牌正式通告函')).toBeInTheDocument();

    await user.click(within(studioDialog).getByLabelText('关闭邮件模板管理'));

    // Open ComposeDialog -> select branded visual template -> expand sandboxed visual stationery preview
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const composeDialog = await screen.findByRole('dialog');
    const tplSelect = within(composeDialog).getByLabelText('套用邮件模板');
    await user.selectOptions(tplSelect, 'tpl_rfq_first');

    const toggleVisualBtn = await within(composeDialog).findByRole('button', {
      name: /预览视觉信纸/,
    });
    await user.click(toggleVisualBtn);

    const composeIframe = within(composeDialog).getByTitle(
      '写信视觉信纸预览',
    ) as HTMLIFrameElement;
    expect(composeIframe.getAttribute('sandbox')).toBe('');
    expect(composeIframe.getAttribute('referrerpolicy')).toBe('no-referrer');
    await user.click(within(composeDialog).getByLabelText('关闭写信窗口'));
  });

  it('真名片视觉工作室（AI 生成 3 套 + 90×54mm 画布交互）与标准 X.509 证书一键密钥握手及停用吊销拒握手', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    // 1. Open unified "编辑电子名片" 3-tab modal -> AI generate 3 candidates -> apply & save
    const cardSection = await screen.findByLabelText('电子名片与签名档');
    await user.click(within(cardSection).getByRole('button', { name: '编辑电子名片' }));

    const cardDialog = await screen.findByRole('dialog');
    expect(within(cardDialog).getByRole('tab', { name: '真名片视觉设计' })).toBeInTheDocument();
    expect(within(cardDialog).getByRole('tab', { name: '签名档与落款' })).toBeInTheDocument();
    expect(within(cardDialog).getByRole('tab', { name: '对外核验页预览' })).toBeInTheDocument();

    await user.type(
      within(cardDialog).getByLabelText('AI 名片风格提示词'),
      '高端新能源深空科技感，突出火焰配色',
    );
    await user.click(within(cardDialog).getByRole('button', { name: '生成 3 套' }));

    const candidatesWrap = await within(cardDialog).findByTestId('ai-card-candidates');
    const candidateButtons = within(candidatesWrap).getAllByRole('button');
    expect(candidateButtons).toHaveLength(3);
    expect(within(cardDialog).getByTestId('ai-card-engine-source')).toHaveTextContent(
      '内置设计引擎',
    );

    await user.click(candidateButtons[1]);
    expect(within(cardDialog).getByTestId('business-card-stage')).toBeInTheDocument();
    expect(
      within(cardDialog).getByText('名片二维码预览位 · 指向企业公开自述页'),
    ).toBeInTheDocument();
    await user.click(within(cardDialog).getByRole('button', { name: '保存为默认名片' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // 2. X.509 Certificate & Real Cryptographic Handshake on active Bot (nested under 高级安全与核验设置 in V2.4)
    await user.click(screen.getByTestId('advanced-security-toggle'));
    const certSection = await screen.findByLabelText('加密证书与密钥握手');
    expect(within(certSection).getByText(/标准 X\.509 \/ SSL 加密证书与密钥握手/)).toBeInTheDocument();
    expect(within(certSection).getByRole('button', { name: /下载公钥证书/ })).toBeInTheDocument();

    await user.click(within(certSection).getByRole('button', { name: '一键密钥握手验证' }));
    const receipt = await within(certSection).findByTestId('cert-handshake-receipt');
    expect(receipt).toHaveTextContent('密钥握手验证通过');
    expect(receipt).toHaveTextContent('Ed25519');

    // 3. Stop Bot -> certificate becomes revoked -> handshake MUST fail!
    await user.click(screen.getByRole('button', { name: '停用并交接' }));
    const stopDialog = await screen.findByRole('dialog');
    await user.click(within(stopDialog).getByRole('button', { name: /立即停用/ }));

    await waitFor(() => {
      expect(within(screen.getByLabelText('加密证书与密钥握手')).getByText('证书已吊销')).toBeInTheDocument();
    });
    await user.click(
      within(screen.getByLabelText('加密证书与密钥握手')).getByRole('button', {
        name: '一键密钥握手验证',
      }),
    );
    expect(
      await within(screen.getByLabelText('加密证书与密钥握手')).findByText(/证书已吊销，握手验证失败/),
    ).toBeInTheDocument();
  });

  it('联系人三分组（外部联系人 / 内部 Bot / 外部 Bot）与邮件详情「内部转发给 Bot」断外链防呆弹窗', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="contacts" />);

    const groupNav = await screen.findByLabelText('联系人分组');
    expect(within(groupNav).getByRole('button', { name: /外部联系人/ })).toBeInTheDocument();
    expect(within(groupNav).getByRole('button', { name: /内部 Bot（本企业）/ })).toBeInTheDocument();
    expect(within(groupNav).getByRole('button', { name: /外部 Bot/ })).toBeInTheDocument();

    await user.click(within(groupNav).getByRole('button', { name: /内部 Bot（本企业）/ }));
    expect((await screen.findAllByText('采购助手 Bot')).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/本企业内部/).length).toBeGreaterThanOrEqual(1);
    // P2: internal_bot contact hides "添加新邮箱" button (managed under 我的 Bot)
    expect(screen.queryByRole('button', { name: '添加新邮箱' })).not.toBeInTheDocument();

    // Switch to Mail -> open "内部转发给 Bot" modal -> verify blue isolation banner & submit
    await user.click(screen.getByRole('button', { name: '邮件' }));
    expect(
      await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ }),
    ).toBeInTheDocument();

    // Compact dropdown filter works cleanly alongside left vertical Bot filter
    const filterSelect = screen.getByLabelText('按 Bot 邮箱筛选') as HTMLSelectElement;
    expect(filterSelect.value).toBe('all');

    await user.click(screen.getByRole('button', { name: '内部转发给 Bot' }));
    const fwdDialog = await screen.findByRole('dialog');
    expect(
      within(fwdDialog).getByText(/纯内部新线程，已自动隔离外部收件人，内置 ≤3 跳防循环保护/),
    ).toBeInTheDocument();

    await user.type(
      within(fwdDialog).getByLabelText(/内部批注/),
      '请跟单 Bot 协助核对交付周期',
    );
    await user.click(within(fwdDialog).getByRole('button', { name: '确认内部转发' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(await screen.findByText(/已纯内部转交给/)).toBeInTheDocument();
  });

  it('「人带领多 Bot」日历重构：我的日程 + 无行程管家委派卡 + 我名下 Bot 日历筛选 + 新建归属主体 + HTTP 默认今天周', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="calendar" />);

    expect(await screen.findByText('我的日程')).toBeInTheDocument();
    expect(screen.getByText('我的私人日程')).toBeInTheDocument();
    expect(screen.getByText('Bot 仅可见忙闲')).toBeInTheDocument();
    expect(screen.getByText('我名下 Bot 的日历')).toBeInTheDocument();
    expect(screen.getByText('已授权的 Bot 可协作管理日程')).toBeInTheDocument();
    // Removed cluttered left-sidebar cards (including V2.4 removal of 我的行程管家 Bot) while keeping deadline markers inside main grid
    expect(screen.queryByText('我的行程管家 Bot')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('我的行程管家 Bot')).not.toBeInTheDocument();
    expect(screen.queryByText('你的行程管家')).not.toBeInTheDocument();
    expect(screen.queryByText('私人日历读取授权')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '撤销私人日历读取授权' })).not.toBeInTheDocument();
    expect(screen.queryByText('只读任务截止标尺')).not.toBeInTheDocument();
    expect(await screen.findByTestId('readonly-deadline-marker')).toBeInTheDocument();

    // Wait for active Bots to finish loading before interacting with Bot calendar checkboxes
    const b2Checkbox = (await screen.findByRole('checkbox', {
      name: /采购助手 Bot/,
    })) as HTMLInputElement;

    // Uncheck b2's Bot calendar -> hides b2 events; recheck restores
    expect(b2Checkbox.checked).toBe(true);
    await user.click(b2Checkbox);
    expect(b2Checkbox.checked).toBe(false);
    await user.click(b2Checkbox);
    expect(b2Checkbox.checked).toBe(true);

    // Open Create Event modal -> choose Bot owner ("归属主体")
    await user.click(screen.getByRole('button', { name: '新建日程' }));
    const createDialog = await screen.findByRole('dialog');
    const ownerSelect = within(createDialog).getByLabelText('归属主体');
    await user.selectOptions(ownerSelect, 'b3');
    await user.type(within(createDialog).getByLabelText('日程标题'), '询价跟单 Bot 自动回访提醒');
    await user.click(within(createDialog).getByRole('button', { name: '创建并发送邀请' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(await screen.findByText('询价跟单 Bot 自动回访提醒')).toBeInTheDocument();

    // Verify HTTP-mode default week lands on the current week containing today (never jumping to next week!)
    const httpLikeAdapter = new MockDataAdapter('normal_daily');
    Object.defineProperty(httpLikeAdapter, 'mode', { value: 'http' });
    Object.defineProperty(httpLikeAdapter, 'supportsScenarioSwitch', { value: false });
    const weekSpy = vi.spyOn(httpLikeAdapter, 'getCalendarWeek');
    render(<StandaloneShellApp adapter={httpLikeAdapter} initialApp="calendar" />);
    await waitFor(() => {
      expect(weekSpy).toHaveBeenCalled();
    });
    const calledWeekStart = weekSpy.mock.calls[0][0];
    expect(calledWeekStart).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    const startMs = new Date(`${calledWeekStart}T00:00:00Z`).getTime();
    const today = new Date();
    const todayIso = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`;
    const todayMs = new Date(`${todayIso}T00:00:00Z`).getTime();
    // Monday <= today <= Sunday (within 0..6 days of weekStart)
    const diffDays = Math.round((todayMs - startMs) / 86_400_000);
    expect(diffDays).toBeGreaterThanOrEqual(0);
    expect(diffDays).toBeLessThanOrEqual(6);
    weekSpy.mockRestore();
  });
});
