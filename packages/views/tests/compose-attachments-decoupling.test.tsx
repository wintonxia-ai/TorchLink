import { describe, expect, it } from 'vitest';
import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { StandaloneShellApp } from '../../../apps/standalone-shell/src/App';

describe('ComposeDialog · 多收件人共用附件与独立正文按字段解耦回归测试', () => {
  it('红队复现链路：单改 A 正文并确认后移除共用 PDF，A 保留独立正文、同步移除 PDF、撤回确认并在草稿重开与已发送箱保持 0 残留', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    // 1. 打开写邮件，填三收件人 + 主题 File350 + 共用正文 Shared + 添加共用附件 PDF
    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    await user.type(
      screen.getByLabelText(/收件人/),
      'a@one.example,b@two.example,c@three.example',
    );
    await user.type(screen.getByLabelText('主题'), 'File350');
    await user.type(screen.getByLabelText('正文'), 'Shared');
    await user.click(screen.getByRole('button', { name: '添加询价附件' }));

    expect(await screen.findByText(/将分别发送 3 封 · 逐封查看/)).toBeInTheDocument();
    expect(within(screen.getByRole('tabpanel')).getByText('询价技术参数说明_1.pdf')).toBeInTheDocument();

    // 2. 仅修改 A 的独立正文为 Only A，点击“重新核查本封”使 A 变为“本人已确认”
    const vendorBody = screen.getByLabelText('本封独立正文');
    await user.clear(vendorBody);
    await user.type(vendorBody, 'Only A');
    await user.click(screen.getByRole('button', { name: '重新核查本封' }));

    await waitFor(() => {
      expect(within(screen.getAllByRole('tab')[0]).getByText('本人已确认')).toBeInTheDocument();
    });

    // 3. 在上方共用附件区移除 询价技术参数说明_1.pdf
    await user.click(screen.getByLabelText('移除附件 询价技术参数说明_1.pdf'));

    // 断言：A 保留独立正文 Only A、确认被撤回为需重审、发送禁用、A 附件预览不再含已移除 PDF
    await waitFor(() => {
      expect(within(screen.getAllByRole('tab')[0]).getByText('需重审')).toBeInTheDocument();
    });
    expect((screen.getByLabelText('本封独立正文') as HTMLTextAreaElement).value).toBe('Only A');
    expect(
      within(screen.getByRole('tabpanel')).queryByText('询价技术参数说明_1.pdf'),
    ).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: '分别发送 3 封' })).toBeDisabled();

    // 4. 存草稿 -> 关闭 -> 从草稿箱重开，验证状态 100% 保持
    await user.click(screen.getByRole('button', { name: '存草稿' }));
    await user.click(screen.getByLabelText('关闭写信窗口'));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /草稿箱/ }));
    expect(await screen.findByText('File350')).toBeInTheDocument();
    await user.click(screen.getAllByRole('button', { name: '继续编辑' })[0]);

    expect(((await screen.findByLabelText('本封独立正文')) as HTMLTextAreaElement).value).toBe(
      'Only A',
    );
    expect(
      within(screen.getByRole('tabpanel')).queryByText('询价技术参数说明_1.pdf'),
    ).not.toBeInTheDocument();
    expect(within(screen.getAllByRole('tab')[0]).getByText('需重审')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '分别发送 3 封' })).toBeDisabled();

    // 5. 逐封重新核查/确认 A/B/C 后发送
    await user.click(screen.getByRole('button', { name: '重新核查本封' }));
    await waitFor(() => {
      expect(within(screen.getAllByRole('tab')[0]).getByText('本人已确认')).toBeInTheDocument();
    });

    await user.click(screen.getAllByRole('tab')[1]);
    await user.click(screen.getByRole('button', { name: '本人确认本封' }));
    await user.click(screen.getAllByRole('tab')[2]);
    await user.click(screen.getByRole('button', { name: '本人确认本封' }));

    await user.click(screen.getByRole('button', { name: '分别发送 3 封' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // 6. 校验已发送箱与消息详情：A 正文 Only A 无 PDF，B/C 正文 Shared 无 PDF
    const sentThreads = await adapter.listMailThreads({ folder: 'sent' });
    const sentA = sentThreads.find(
      (t) => t.subject === 'File350' && t.fromEmail === 'a@one.example',
    );
    const sentB = sentThreads.find(
      (t) => t.subject === 'File350' && t.fromEmail === 'b@two.example',
    );
    const sentC = sentThreads.find(
      (t) => t.subject === 'File350' && t.fromEmail === 'c@three.example',
    );

    expect(sentA).toBeDefined();
    expect(sentB).toBeDefined();
    expect(sentC).toBeDefined();

    expect(sentA!.messages[0].bodyText).toBe('Only A');
    expect(sentA!.messages[0].attachments).toHaveLength(0);
    expect(sentB!.messages[0].bodyText).toBe('Shared');
    expect(sentB!.messages[0].attachments).toHaveLength(0);
    expect(sentC!.messages[0].bodyText).toBe('Shared');
    expect(sentC!.messages[0].attachments).toHaveLength(0);
  }, 15_000);

  it('反向用例：先改 A 正文并确认 A，再新增共用附件，A 同步获得新共用附件、保留 Only A 且恢复待重新核查', async () => {
    const user = userEvent.setup();
    const adapter = new MockDataAdapter('normal_daily');
    render(<StandaloneShellApp adapter={adapter} />);

    await user.click(await screen.findByRole('button', { name: '写邮件' }));
    await user.type(
      screen.getByLabelText(/收件人/),
      'a@one.example,b@two.example,c@three.example',
    );
    await user.type(screen.getByLabelText('主题'), 'File350-Add');
    await user.type(screen.getByLabelText('正文'), 'Shared');

    expect(await screen.findByText(/将分别发送 3 封 · 逐封查看/)).toBeInTheDocument();

    // 先修改 A 正文为 Only A 并确认 A
    const vendorBody = screen.getByLabelText('本封独立正文');
    await user.clear(vendorBody);
    await user.type(vendorBody, 'Only A');
    await user.click(screen.getByRole('button', { name: '重新核查本封' }));

    await waitFor(() => {
      expect(within(screen.getAllByRole('tab')[0]).getByText('本人已确认')).toBeInTheDocument();
    });

    // 再在上方新增共用附件
    await user.click(screen.getByRole('button', { name: '添加询价附件' }));

    // 断言：A 同步获得新共用附件、保留 Only A、且恢复为“需重审”（发送禁用）
    await waitFor(() => {
      expect(within(screen.getAllByRole('tab')[0]).getByText('需重审')).toBeInTheDocument();
    });
    expect((screen.getByLabelText('本封独立正文') as HTMLTextAreaElement).value).toBe('Only A');
    expect(
      within(screen.getByRole('tabpanel')).getByText('询价技术参数说明_1.pdf'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '分别发送 3 封' })).toBeDisabled();
  });
});
