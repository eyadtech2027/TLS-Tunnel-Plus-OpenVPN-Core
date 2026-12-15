import os
import re
import sys

BASE = "main/src/main/cpp/openvpn/src/openvpn"

def read_file(name):
    with open(os.path.join(BASE, name), "r", encoding="utf-8") as f:
        return f.read()

def write_file(name, content):
    with open(os.path.join(BASE, name), "w", encoding="utf-8") as f:
        f.write(content)

def patch_options_h():
    content = read_file("options.h")
    if "scramble_method" in content:
        print("[OK] options.h already patched")
        return
    target = "struct connection_entry"
    idx = content.find(target)
    if idx == -1:
        sys.exit("[ERR] Could not find struct connection_entry in options.h")
    brace = content.find("{", idx)
    insertion = """
    const char *scramble_method;
    const char *scramble_key;
"""
    content = content[:brace+1] + insertion + content[brace+1:]
    write_file("options.h", content)
    print("[OK] Patched options.h")

def patch_options_c():
    content = read_file("options.c")
    if 'streq(p[0], "scramble")' in content:
        print("[OK] options.c already patched")
        return
    target = 'else if (streq(p[0], "proto")'
    idx = content.find(target)
    if idx == -1:
        sys.exit("[ERR] Could not find proto option in options.c")
    insertion = """else if (streq(p[0], "scramble") && p[1])
    {
        VERIFY_PERMISSION(OPT_P_GENERAL | OPT_P_CONNECTION);
        options->ce.scramble_method = p[1];
        options->ce.scramble_key = p[2] ? p[2] : "";
    }
    """
    content = content[:idx] + insertion + content[idx:]
    write_file("options.c", content)
    print("[OK] Patched options.c")

def patch_socket_h():
    content = read_file("socket.h")

    # 1. Add fields to struct link_socket
    if "const char *scramble_method;" not in content:
        m = re.search(r"struct link_socket\s*\{", content)
        if not m:
            sys.exit("[ERR] Could not find struct link_socket in socket.h")
        ins = "\n    const char *scramble_method;\n    const char *scramble_key;\n"
        content = content[:m.end()] + ins + content[m.end():]
        print("[OK] Added scramble fields to struct link_socket")

    # 2. Add scramble helper functions
    if "buffer_scramble(" not in content:
        helper = """
/* --- XOR / Scramble Patch --- */
static inline void
buffer_mask(struct buffer *buf, const char *mask, int xormasklen)
{
    int i;
    uint8_t *b;
    if (xormasklen > 0)
    {
        for (i = 0, b = BPTR(buf); i < BLEN(buf); i++, b++)
        {
            *b = *b ^ mask[i % xormasklen];
        }
    }
}

static inline void
buffer_xorptrpos(struct buffer *buf)
{
    int i;
    uint8_t *b;
    for (i = 0, b = BPTR(buf); i < BLEN(buf); i++, b++)
    {
        *b = *b ^ ((i + 1) & 0xFF);
    }
}

static inline void
buffer_reverse(struct buffer *buf)
{
    int len = BLEN(buf);
    if (len > 2)
    {
        uint8_t *b_start = BPTR(buf) + 1;
        uint8_t *b_end = BPTR(buf) + len - 1;
        while (b_start < b_end)
        {
            uint8_t tmp = *b_start;
            *b_start++ = *b_end;
            *b_end-- = tmp;
        }
    }
}

static inline void
buffer_scramble(struct buffer *buf, const char *method, const char *key, bool is_read)
{
    if (!method || !buf || BLEN(buf) <= 0)
    {
        return;
    }
    int keylen = key ? (int)strlen(key) : 0;
    if (strcmp(method, "xormask") == 0)
    {
        buffer_mask(buf, key, keylen);
    }
    else if (strcmp(method, "xorptrpos") == 0)
    {
        buffer_xorptrpos(buf);
    }
    else if (strcmp(method, "reverse") == 0)
    {
        buffer_reverse(buf);
    }
    else if (strcmp(method, "obfuscate") == 0)
    {
        if (is_read)
        {
            buffer_mask(buf, key, keylen);
            buffer_xorptrpos(buf);
            buffer_reverse(buf);
            buffer_xorptrpos(buf);
        }
        else
        {
            buffer_xorptrpos(buf);
            buffer_reverse(buf);
            buffer_xorptrpos(buf);
            buffer_mask(buf, key, keylen);
        }
    }
}
"""
        # Insert helpers before link_socket_read
        m_read = re.search(r"static inline (?:ssize_t|int)\s*\nlink_socket_read\(", content)
        if not m_read:
            sys.exit("[ERR] Could not find link_socket_read in socket.h")
        content = content[:m_read.start()] + helper + "\n" + content[m_read.start():]
        print("[OK] Added scramble helpers to socket.h")

    # 3. Hook link_socket_read (unscramble after read)
    if "/* XOR_HOOK_READ */" not in content:
        m_read = re.search(r"(static inline (?:ssize_t|int)\s*\nlink_socket_read\([^)]*\)\s*\{)(.*?)(\n\})", content, re.S)
        if not m_read:
            sys.exit("[ERR] Could not parse link_socket_read body")
        body = m_read.group(2)
        # Replace final return with unscrambling
        new_body = re.sub(
            r"return\s+([^;]+);",
            r"{ ssize_t _xor_res = (\1); if (_xor_res > 0 && sock->scramble_method) { buffer_scramble(buf, sock->scramble_method, sock->scramble_key, true); } /* XOR_HOOK_READ */ return _xor_res; }",
            body
        )
        content = content[:m_read.start(2)] + new_body + content[m_read.end(2):]
        print("[OK] Hooked link_socket_read")

    # 4. Hook link_socket_write (scramble before write)
    if "/* XOR_HOOK_WRITE */" not in content:
        m_write = re.search(r"(static inline (?:ssize_t|int)\s*\nlink_socket_write\([^)]*\)\s*\{)", content)
        if not m_write:
            sys.exit("[ERR] Could not find link_socket_write in socket.h")
        hook = "\n    if (sock->scramble_method) { buffer_scramble(buf, sock->scramble_method, sock->scramble_key, false); } /* XOR_HOOK_WRITE */\n"
        content = content[:m_write.end()] + hook + content[m_write.end():]
        print("[OK] Hooked link_socket_write")

    write_file("socket.h", content)

def patch_init_c():
    content = read_file("init.c")
    if "/* XOR_INIT_HOOK */" in content:
        print("[OK] init.c already patched")
        return
    target = "link_socket_init_phase1("
    idx = content.find(target)
    if idx == -1:
        sys.exit("[ERR] Could not find link_socket_init_phase1 in init.c")
    # Find the end of the link_socket_init_phase1(...); statement
    semi = content.find(");", idx)
    if semi == -1:
        sys.exit("[ERR] Could not find end of link_socket_init_phase1 call")
    # Extract the first argument (socket pointer)
    arg_str = content[idx + len(target):semi].split(",")[0].strip()
    hook = f"\n    {arg_str}->scramble_method = c->options.ce.scramble_method;\n    {arg_str}->scramble_key = c->options.ce.scramble_key; /* XOR_INIT_HOOK */\n"
    content = content[:semi+2] + hook + content[semi+2:]
    write_file("init.c", content)
    print(f"[OK] Patched init.c using socket expr: {arg_str}")

if __name__ == "__main__":
    patch_options_h()
    patch_options_c()
    patch_socket_h()
    patch_init_c()
    print("[DONE] Full XOR / Scramble patch applied successfully.")
    
