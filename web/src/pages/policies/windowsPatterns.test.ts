import { describe, expect, it } from 'vitest';
import { checkEntry, checkWindowsPattern } from './content';

describe('Windows scan exclusion patterns (client pre-check; the server applies the agent grammar)', () => {
  it('accepts the documented shapes', () => {
    for (const ok of ['C:\\Backups\\', 'D:\\db\\data.mdf', '%ProgramData%\\Vendor\\cache\\*.tmp', '*.vhdx', 'pagefile.sys', '%ProgramFiles(x86)%\\App\\']) {
      expect(checkWindowsPattern(ok)).toBeNull();
    }
  });
  it('refuses what can never be valid, with a reason', () => {
    for (const bad of ['C:/a', '\\\\server\\share\\', 'relative\\path', 'C:\\a\\..\\b', 'C:\\a\\\\b', 'C:\\a**\\', 'a:b', 'C:\\a|b']) {
      expect(checkWindowsPattern(bad)).toMatch(/./);
    }
  });
  it('is the check used by windows_path_list fields, not the POSIX one', () => {
    expect(checkEntry('windows_path_list', 'C:\\Backups\\')).toBeNull();
    expect(checkEntry('path_list', 'C:\\Backups\\')).not.toBeNull();
  });
});
