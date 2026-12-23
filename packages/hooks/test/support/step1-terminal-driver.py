import json, os, pty, re, select, signal, sys, time
expect, limit, argv = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    try:
        os.execvpe(argv[0], argv, os.environ)
    finally:
        os._exit(127)
prompt = re.compile(rb'Type ([^\r\n]{1,200}?) to confirm this change\. ')
buf, typed, deadline, timed_out = b'', None, time.time() + limit, False
while True:
    if time.time() > deadline:
        timed_out = True
        os.kill(pid, signal.SIGKILL)
        break
    ready, _, _ = select.select([fd], [], [], 0.5)
    if fd not in ready:
        continue
    try:
        data = os.read(fd, 65536)
    except OSError:
        data = b''
    if not data:
        break
    buf += data
    if typed is None:
        found = prompt.search(buf)
        if found:
            phrase = found.group(1).decode('utf-8', 'replace')
            if re.fullmatch(expect, phrase):
                typed = phrase
                os.write(fd, phrase.encode() + b'\r')
            else:
                typed = ''
                os.write(fd, b'\r')
_, status = os.waitpid(pid, 0)
code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)
print(json.dumps({'code': code, 'typed': typed, 'timedOut': timed_out, 'output': buf.decode('utf-8', 'replace')}))
