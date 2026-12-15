import os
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
    if "buffer_scramble" in content:
        print("[OK] socket.h already patched")
        return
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
    target = "#endif /* ifndef SOCKET_H */"
    idx = content.rfind(target)
    if idx == -1:
        idx = content.rfind("#endif")
    content = content[:idx] + helper + "\n" + content[idx:]
    write_file("socket.h", content)
    print("[OK] Patched socket.h")

if __name__ == "__main__":
    patch_options_h()
    patch_options_c()
    patch_socket_h()
    print("[DONE] Base XOR patch applied successfully.")
  
