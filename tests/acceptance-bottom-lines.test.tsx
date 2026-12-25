import { describe, expect, it } from 'vitest';
import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { StandaloneShellApp } from '../apps/standalone-shell/src/App';

describe('TorchLink V2.0 · 8 条必过 UX 与防呆验收底线', () => {
  it('底线 1（防错选对象）：切邮件/联系人分组或空搜索同步清空详情；点“写邮件”必为本人且全空', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    expect(
      await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ }),
    ).toBeInTheDocument();

    const searchInput = screen.getByLabelText('全局搜索');
    await user.type(searchInput, '完全不存在的关键词XYZ999');

    await waitFor(() => {
      expect(screen.getByText('当前无可展示的邮件')).toBeInTheDocument();
    });
    expect(
      screen.queryByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ }),
    ).not.toBeInTheDocument();

    await user.clear(searchInput);
    await user.click(screen.getByRole('button', { name: '联系人' }));
    expect(await screen.findByText(/恒星电气有限公司 · 候选供应商销售窗口/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /外部 Bot/ }));
    const contactDetail = screen.getByLabelText('联系人详情');
    await waitFor(() => {
      expect(within(contactDetail).getByText('恒星报价助手 Bot')).toBeInTheDocument();
    });

    await user.type(searchInput, '不存在联系人ZZZ');
    await waitFor(() => {
      expect(within(contactDetail).getByText('未选中联系人')).toBeInTheDocument();
    });

    await user.clear(searchInput);
    await user.click(screen.getByRole('button', { name: '邮件' }));
    expect(
      await screen.findByRole('heading', { name: /两台 500 kW 储能变流器报价修订/ }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const senderSelect = await screen.findByLabelText('发件身份');
    expect((senderSelect as HTMLSelectElement).value).toBe('human');
    expect((screen.getByLabelText(/收件人/) as HTMLInputElement).value).toBe('');
    expect((screen.getByLabelText('主题') as HTMLInputElement).value).toBe('');
    expect((screen.getByLabelText('正文') as HTMLTextAreaElement).value).toBe('');
  });

  it('底线 2（多供应商隔离询价）：三家询价生成三份独立预览与三条独立会话；逐封本人确认且改一封仅重审该封', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    await screen.findByRole('button', { name: '写邮件' });
    await user.click(screen.getByRole('button', { name: '写邮件' }));

    await user.type(
      screen.getByLabelText(/收件人/),
      'sales@starlight.example, wang@agent.example, quote@beichen.example',
    );
    await user.type(screen.getByLabelText('主题'), '500 kW 储能变流器标准询价');
    await user.type(screen.getByLabelText('正文'), '请提供贵司含税报价单与交期说明。');

    expect(await screen.findByText(/将分别发送 3 封 · 逐封查看/)).toBeInTheDocument();
    const tabs = screen.getAllByRole('tab');
    expect(tabs).toHaveLength(3);

    // R-P1-3：未逐封确认前，三封均为“待本人确认”且发送禁用
    expect(within(tabs[0]).getByText('待本人确认')).toBeInTheDocument();
    expect(within(tabs[1]).getByText('待本人确认')).toBeInTheDocument();
    expect(within(tabs[2]).getByText('待本人确认')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '分别发送 3 封' })).toBeDisabled();

    // 验证第一家独立预览只含本方地址，不含其他两家地址
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText(/sales@starlight\.example/)).toBeInTheDocument();
    expect(within(panel).queryByText(/wang@agent\.example/)).not.toBeInTheDocument();
    expect(within(panel).queryByText(/quote@beichen\.example/)).not.toBeInTheDocument();

    // 逐封确认第 2、3 封
    await user.click(tabs[1]);
    await user.click(screen.getByRole('button', { name: '本人确认本封' }));
    await user.click(tabs[2]);
    await user.click(screen.getByRole('button', { name: '本人确认本封' }));
    expect(within(tabs[1]).getByText('本人已确认')).toBeInTheDocument();
    expect(within(tabs[2]).getByText('本人已确认')).toBeInTheDocument();

    // 修改第 1 封内容 -> 仅第 1 封显示“需重审”，其余 2 封保持“本人已确认”
    await user.click(tabs[0]);
    const vendorBody = screen.getByLabelText('本封独立正文');
    await user.type(vendorBody, '补充：请附质保年限说明。');

    expect(within(tabs[0]).getByText('需重审')).toBeInTheDocument();
    expect(within(tabs[1]).getByText('本人已确认')).toBeInTheDocument();
    expect(within(tabs[2]).getByText('本人已确认')).toBeInTheDocument();

    // 仅重审本封后可发送，并生成 3 条完全独立的会话
    await user.click(screen.getByRole('button', { name: '重新核查本封' }));
    await waitFor(() => {
      expect(within(tabs[0]).getByText('本人已确认')).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: '分别发送 3 封' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    const sentThreads = await adapter.listMailThreads({ folder: 'sent' });
    const rfqThreads = sentThreads.filter((t) => t.subject.includes('500 kW 储能变流器标准询价'));
    expect(rfqThreads).toHaveLength(3);
    expect(rfqThreads.every((t) => t.participants.length === 2)).toBe(true);
    const allRecipients = rfqThreads.map((t) => t.fromEmail).sort();
    expect(allRecipients).toEqual([
      'quote@beichen.example',
      'sales@starlight.example',
      'wang@agent.example',
    ]);
  });

  it('底线 3（起草 ≠ 放行 & 接管立停 & 疑似留货双控）：起草不自动发、接管立停、留货切发件人不放行', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    expect(await screen.findByText('由助手起草，等你确认')).toBeInTheDocument();
    expect(screen.getByText(/待自动处理 1 项/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '人工接管' }));
    expect(await screen.findByText(/已由你接手（Bot 自动回复已立停）/)).toBeInTheDocument();
    expect(screen.queryByText(/待自动处理/)).not.toBeInTheDocument();

    const updatedThreads = await adapter.listMailThreads({ folder: 'inbox' });
    const m1 = updatedThreads.find((t) => t.id === 'm1');
    expect(m1?.humanTakenOver).toBe(true);
    expect(m1?.botHandling).toBe(false);
    expect(m1?.botQueuedAutoReplies).toBe(0);

    await user.click(screen.getByRole('button', { name: '写邮件' }));
    await user.type(screen.getByLabelText(/收件人/), 'wang@agent.example');
    await user.type(screen.getByLabelText('主题'), 'Re: 报价确认');
    await user.type(screen.getByLabelText('正文'), '好的，同意先留两台排产。');

    expect(
      await screen.findByText(/这句话可能表示同意留货，已暂停自动回复与直接发送/),
    ).toBeInTheDocument();
    expect(screen.getByText(/采购总监 李明 与 法务部/)).toBeInTheDocument();

    const sendBtn = screen.getByRole('button', { name: '发送邮件' });
    expect(sendBtn).toBeDisabled();

    await user.selectOptions(screen.getByLabelText('发件身份'), 'bot');
    expect(screen.getByRole('button', { name: '发送邮件' })).toBeDisabled();
    await user.selectOptions(screen.getByLabelText('发件身份'), 'human');
    expect(screen.getByRole('button', { name: '发送邮件' })).toBeDisabled();
  });

  it('底线 4（草稿持久 & 未知防重发）：存草稿重开内容一致；in_flight_unknown 诚实提示且确认未发永久作废旧审批', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('high_risk_unknown_send');
    render(<StandaloneShellApp adapter={adapter} />);

    await screen.findByRole('button', { name: '写邮件' });
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    await user.type(screen.getByLabelText(/收件人/), 'sales@starlight.example');
    await user.type(screen.getByLabelText('主题'), '草稿持久化验证主题');
    await user.type(screen.getByLabelText('正文'), '草稿持久化正文：质保期请明确为 24 个月。');
    await user.click(screen.getByRole('button', { name: '存草稿' }));
    await user.click(screen.getByLabelText('关闭写信窗口'));

    await user.click(screen.getByRole('button', { name: /草稿箱/ }));
    expect(await screen.findByText('草稿持久化验证主题')).toBeInTheDocument();

    const editBtns = screen.getAllByRole('button', { name: '继续编辑' });
    await user.click(editBtns[0]);
    expect(((await screen.findByLabelText('主题')) as HTMLInputElement).value).toBe('草稿持久化验证主题');
    expect((screen.getByLabelText('正文') as HTMLTextAreaElement).value).toBe(
      '草稿持久化正文：质保期请明确为 24 个月。',
    );
    await user.click(screen.getByLabelText('关闭写信窗口'));

    // 查看发送结果待核邮件（E-P1-1：明示不承诺外部服务商只投递一次）
    await user.click(screen.getByRole('button', { name: /收件箱/ }));
    await user.click(await screen.findByText(/北辰能源 · 报价邮箱/));
    const reader = screen.getByLabelText('邮件阅读区');
    expect(
      within(reader).getByText(/本系统不会自动重发，但不承诺外部服务商\/收件方只投递一次/),
    ).toBeInTheDocument();
    expect(within(reader).queryByText(/服务商已受理/)).not.toBeInTheDocument();
    expect(within(reader).getByRole('button', { name: '重发已锁定' })).toBeDisabled();

    // 底层审批冻结 + 同幂等键重复提交绝不重复发信
    adapter.setSimulateNextSendUnknown(true);
    const check = await adapter.preSendCheck({
      senderMode: 'human',
      recipients: ['quote@beichen.example'],
      subject: '测试未知回执',
      body: '测试正文',
      attachments: [],
    });
    const freeze = check.primaryFreeze!;
    const first = await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_double_click_test',
      fencing_epoch: freeze.fencingEpoch,
    });
    const second = await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: 'idem_double_click_test',
      fencing_epoch: freeze.fencingEpoch,
    });
    expect(first.actions[0].state).toBe('in_flight_unknown');
    expect(second.createdThreads).toHaveLength(0);

    // 人工已发箱核验登记 -> 确认未发 -> 旧审批作废
    await user.click(within(reader).getByRole('button', { name: '人工已发箱核验登记' }));
    await user.click(
      within(reader).getByRole('button', { name: /确认未发（作废旧令牌）/ }),
    );
    expect(
      await within(reader).findByText(/已核对未发出（旧令牌已作废，须新建审批）/),
    ).toBeInTheDocument();
  });

  it('底线 5（日历隐私与隔离）：私人忙碌块无外发入口；按受邀人预览互不见他方与内部截止；撤权显未知不推空闲', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="calendar" />);

    await user.click(await screen.findByText('忙碌（私人日历）'));
    const detail = screen.getByTestId('calendar-event-detail');
    expect(within(detail).getByText('私人只读忙闲块 · 无外发邮件入口')).toBeInTheDocument();
    expect(
      within(detail).queryByRole('button', { name: /改期|发邮件|取消|拒绝/ }),
    ).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '查看外部看到的忙闲' }));
    const dialog = await screen.findByRole('dialog');
    const inviteeSelect = within(dialog).getByLabelText(/选择受邀对象/);

    const previewOutput = await within(dialog).findByTestId('external-preview-output');
    expect(within(previewOutput).getByText(/以下为发往 恒星电气/)).toBeInTheDocument();
    expect(within(previewOutput).queryByText(/鑫源电力/)).not.toBeInTheDocument();
    expect(within(previewOutput).queryByText(/截标截止/)).not.toBeInTheDocument();

    // 切换为北辰能源（contactId = c3）
    await user.selectOptions(inviteeSelect, 'c3');
    expect(await within(previewOutput).findByText(/以下为发往 北辰能源/)).toBeInTheDocument();
    expect(within(previewOutput).queryByText(/恒星电气/)).not.toBeInTheDocument();
    expect(within(previewOutput).queryByText(/鑫源电力/)).not.toBeInTheDocument();
    expect(within(previewOutput).getAllByText('不可用（隐藏原因）').length).toBeGreaterThan(0);

    await user.click(within(dialog).getByLabelText('关闭忙闲预览'));

    // 后端撤销私人日历读取授权（保留向后兼容）-> 立即清除私人块，外部预览显“可用性未知”，绝不推空闲也不依据旧私人块报不可用
    const revokedWeek = await adapter.setPrivateCalendarAuth('revoked');
    expect(revokedWeek.privateAuthState).toBe('revoked');
    expect(revokedWeek.events.some((e) => e.layer === 'private')).toBe(false);

    await user.click(screen.getByRole('button', { name: '查看外部看到的忙闲' }));
    const dialogAfterRevoke = await screen.findByRole('dialog');
    expect(
      await within(dialogAfterRevoke).findAllByText(
        /可用性未知（私人日历已撤销读取，不得推荐为空闲）/,
      ),
    ).not.toHaveLength(0);
    expect(within(dialogAfterRevoke).queryByText('空闲可约')).not.toBeInTheDocument();
  });

  it('底线 6（日历时间一致与只读截止）：新建/改期/拒绝/取消时间一致；改期保留原时段且不改只读截止', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} initialApp="calendar" />);

    expect(await screen.findByTestId('readonly-deadline-marker')).toHaveTextContent('17:00 截标截止');

    await user.click(screen.getAllByText('恒星电气 · 技术交流')[0]);
    const detail = screen.getByTestId('calendar-event-detail');
    await user.click(within(detail).getByRole('button', { name: '改期' }));

    const dialog = await screen.findByRole('dialog');
    const dateInput = within(dialog).getByLabelText('日期');
    const startInput = within(dialog).getByLabelText('开始时间');
    const endInput = within(dialog).getByLabelText('结束时间');

    await user.clear(dateInput);
    await user.type(dateInput, '2026-12-24');
    await user.clear(startInput);
    await user.type(startInput, '16:45');
    await user.clear(endInput);
    await user.type(endInput, '17:30');
    await user.click(within(dialog).getByRole('button', { name: '提交新时段并通知' }));

    expect(await screen.findByText(/系统不会修改任务截止日/)).toBeInTheDocument();
    expect(screen.getByTestId('readonly-deadline-marker')).toHaveTextContent('17:00 截标截止');

    const calData = await adapter.getCalendarWeek();
    const orig = calData.events.find((e) => e.id === 'ev1');
    expect(orig?.date).toBe('2026-12-23');
    expect(orig?.startTime).toBe('10:00');
    expect(
      calData.events.some(
        (e) =>
          e.layer !== 'private' &&
          e.startTime === '16:45' &&
          e.endTime === '17:30' &&
          e.status === 'proposed_pending',
      ),
    ).toBe(true);
    expect(calData.readOnlyDeadlines[0].time).toBe('17:00');

    await user.click(screen.getByRole('button', { name: '月视图' }));
    expect(await screen.findByText(/16:45 拟改期：恒星电气/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '周视图' }));
    await user.click(screen.getAllByText('恒星电气 · 技术交流')[0]);
    await user.click(
      within(screen.getByTestId('calendar-event-detail')).getByRole('button', { name: '拒绝' }),
    );
    expect(await screen.findByText(/已拒绝该时段（未接受）/)).toBeInTheDocument();
  });

  it('底线 7（联系人与核验诚实）：同名不合并；换址未复核不改投；旧号撤销不绿且失联显无法核实并留撤销史', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('deadline_conflict_contact_change');
    render(<StandaloneShellApp adapter={adapter} initialApp="contacts" />);

    const chenmingEntries = await screen.findAllByText('陈明');
    expect(chenmingEntries.length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/chenming@starlight\.example/)).toBeInTheDocument();
    expect(screen.getByText(/chenming@beichen\.example/)).toBeInTheDocument();

    const contactDetail = screen.getByLabelText('联系人详情');
    expect(within(contactDetail).getByText('sales-new@starlight.example')).toBeInTheDocument();
    expect(within(contactDetail).getByText('待复核（不自动改投）')).toBeInTheDocument();

    await user.click(within(contactDetail).getByRole('button', { name: '写邮件' }));
    const toInput = (await screen.findByLabelText(/收件人/)) as HTMLInputElement;
    expect(toInput.value).toBe('sales@starlight.example');
    await user.click(screen.getByLabelText('关闭写信窗口'));

    await user.click(screen.getByRole('button', { name: '我的 Bot' }));
    await user.click(await screen.findByText('原采购 Bot'));
    await user.click(screen.getByRole('button', { name: '编辑电子名片' }));

    const e2Dialog = await screen.findByRole('dialog');
    await user.click(within(e2Dialog).getByRole('tab', { name: '对外核验页预览' }));
    const statusCard = await within(e2Dialog).findByTestId('e2-status-card');
    expect(statusCard).toHaveAttribute('data-tone', 'revoked');
    expect(
      within(statusCard).getByText(/原采购 Bot · 已停用（停用时间：2026-12-18 09:00）/),
    ).toBeInTheDocument();
    expect(within(statusCard).getByText(/另列接任经办：采购助手 Bot/)).toBeInTheDocument();

    await user.click(within(e2Dialog).getByLabelText(/模拟核验服务失联/));
    await waitFor(() => {
      expect(within(e2Dialog).getByTestId('e2-status-card')).toHaveAttribute(
        'data-tone',
        'unreachable',
      );
    });
    expect(
      within(within(e2Dialog).getByTestId('e2-status-card')).getByText(/暂时无法核实/),
    ).toBeInTheDocument();
    expect(within(e2Dialog).getByText(/采购总监李明发起停用并撤销全部代发权限/)).toBeInTheDocument();
  });

  it('底线 8（多 Bot 精准停用与诚实回执）：新 Bot 待批禁发；精准停用其一且无接任人也可停；未签收/未确认通道诚实提示', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('multi_bot_handover_unconfirmed');
    render(<StandaloneShellApp adapter={adapter} initialApp="bots" />);

    await user.click(await screen.findByRole('button', { name: '申请新 Bot' }));
    await user.type(screen.getByLabelText('Bot 名称'), '法务复核 Bot');
    await user.click(screen.getByRole('button', { name: '创建并提交审批' }));

    expect(await screen.findByText('待批准（不可代发）')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '邮件' }));
    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    await user.selectOptions(screen.getByLabelText('发件身份'), 'bot');
    const bots = await adapter.listBots();
    const pendingBot = bots.find((b) => b.name === '法务复核 Bot')!;
    expect(pendingBot.status).toBe('pending_approval');

    await user.selectOptions(screen.getByLabelText('选择代发 Bot'), pendingBot.id);
    await user.type(screen.getByLabelText(/收件人/), 'sales@starlight.example');
    expect(await screen.findByText(/当前处于待批准状态，批准前不可代发邮件/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '发送邮件' })).toBeDisabled();
    await user.click(screen.getByLabelText('关闭写信窗口'));

    await user.click(screen.getByRole('button', { name: '我的 Bot' }));
    await user.click(await screen.findByText('合同初审 Bot'));
    expect(await screen.findByText(/等待接任人签收（尚未完成移交）/)).toBeInTheDocument();
    expect(screen.queryByText(/移交完成/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /还有 2 项待核对/ })).toBeInTheDocument();
    expect(screen.queryByText(/全部停用/)).not.toBeInTheDocument();
    expect(screen.getByText(/torchlink-handover-cli decrypt/)).toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/私钥/)).not.toBeInTheDocument();

    // 精准停用“询价跟单 Bot”（无接任人也可停用）
    await user.click(screen.getByText('询价跟单 Bot'));
    await user.click(await screen.findByRole('button', { name: '停用并交接' }));
    const stopDialog = await screen.findByRole('dialog');
    expect(within(stopDialog).getByText(/确认停用对象：询价跟单 Bot/)).toBeInTheDocument();
    await user.click(within(stopDialog).getByRole('button', { name: '立即停用 询价跟单 Bot' }));

    expect(await screen.findByText(/已停用 · 暂未指定接任人/)).toBeInTheDocument();
    expect(screen.getByText(/仍可由人工正常收发/)).toBeInTheDocument();

    const afterBots = await adapter.listBots();
    expect(afterBots.find((b) => b.id === 'b2')?.status).toBe('active');
    expect(afterBots.find((b) => b.id === 'b3')?.status).not.toBe('active');
  });
});
