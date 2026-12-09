// Recovery fixtures exercise a filesystem that requires unlinking a named body.
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';

if (process.platform === 'linux') {
  const open = fs.openSync;
  fs.openSync = function (path, flags, ...rest) {
    if (typeof flags === 'number' && (flags & 0o20000000) !== 0)
      throw Object.assign(new Error('Unnamed work files are unsupported on this fixture'), {code:'EOPNOTSUPP'});
    return open(path, flags, ...rest);
  };
  syncBuiltinESMExports();
}
