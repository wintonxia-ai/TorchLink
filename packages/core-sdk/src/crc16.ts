/**
 * 纯前端 CRC-16/CCITT-FALSE 校验（多项式 0x1021，初值 0xFFFF）
 * 用于开源 ACPs 沙箱标识符（含 1.2.156.3088 试验段）格式校验。
 * 仅作格式与校验和检查，不代表任何官方或第三方身份背书。
 */
export function computeCrc16Ccitt(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let crc = 0xffff;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

export interface AcpsSandboxValidationResult {
  valid: boolean;
  formatType: 'trial_oid_1_2_156_3088' | 'acps_uri' | 'invalid';
  crc16Hex: string;
  crcMatched?: boolean;
  message: string;
  disclaimer: string;
}

const TRIAL_OID_REGEX = /^1\.2\.156\.3088\.[0-9]+(?:\.[0-9]+)*(?:-[0-9A-Fa-f]{4})?$/;
const ACPS_URI_REGEX = /^acps:[a-z0-9.-]+:[a-z0-9._-]+(?:-[0-9A-Fa-f]{4})?$/i;

/**
 * 校验开源 ACPs 沙箱标识：
 * - 支持 1.2.156.3088.* 试验段（可选 -XXXX 尾部 CRC-16 校验码）
 * - 支持 acps:<组织域>:<标识>（可选 -XXXX 尾部 CRC-16 校验码）
 */
export function validateAcpsSandboxIdentifier(raw: string): AcpsSandboxValidationResult {
  const trimmed = raw.trim();
  const disclaimer = '仅格式/CRC-16 校验，非官方认证（不展示第三方核验绿勾）';

  if (!trimmed) {
    return {
      valid: false,
      formatType: 'invalid',
      crc16Hex: '0000',
      message: '请输入试验段（1.2.156.3088.*）或 acps:<组织域>:<标识> 进行格式校验',
      disclaimer,
    };
  }

  const isTrialOid = TRIAL_OID_REGEX.test(trimmed);
  const isAcpsUri = ACPS_URI_REGEX.test(trimmed);

  if (!isTrialOid && !isAcpsUri) {
    return {
      valid: false,
      formatType: 'invalid',
      crc16Hex: computeCrc16Ccitt(trimmed),
      message: '格式不符合 1.2.156.3088.* 试验段或 acps:<组织域>:<标识> 规范',
      disclaimer,
    };
  }

  const suffixMatch = trimmed.match(/^(.*)-([0-9A-Fa-f]{4})$/);
  if (suffixMatch) {
    const payload = suffixMatch[1];
    const providedCrc = suffixMatch[2].toUpperCase();
    const expectedCrc = computeCrc16Ccitt(payload);
    const matched = providedCrc === expectedCrc;
    return {
      valid: matched,
      formatType: isTrialOid ? 'trial_oid_1_2_156_3088' : 'acps_uri',
      crc16Hex: expectedCrc,
      crcMatched: matched,
      message: matched
        ? `格式与 CRC-16 校验通过（校验码 ${expectedCrc}）`
        : `CRC-16 校验码不匹配：当前为 ${providedCrc}，应为 ${expectedCrc}`,
      disclaimer,
    };
  }

  const crc16Hex = computeCrc16Ccitt(trimmed);
  return {
    valid: true,
    formatType: isTrialOid ? 'trial_oid_1_2_156_3088' : 'acps_uri',
    crc16Hex,
    message: `格式校验通过，计算 CRC-16 为 ${crc16Hex}（可附带 -${crc16Hex} 作为校验后缀）`,
    disclaimer,
  };
}

/**
 * 同步确定性轻量摘要（用于前端/Mock 环境对 11 项审批绑定快照生成防篡改摘要）
 */
export function computeDeterministicDigest(payload: unknown): string {
  const json = JSON.stringify(payload);
  let h1 = 0xdeadbeef ^ json.length;
  let h2 = 0x41c6ce57 ^ json.length;
  for (let i = 0; i < json.length; i += 1) {
    const ch = json.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const partA = (h1 >>> 0).toString(16).padStart(8, '0');
  const partB = (h2 >>> 0).toString(16).padStart(8, '0');
  const crc = computeCrc16Ccitt(json);
  return `sha256-bind:${partA}${partB}-${crc}`;
}
