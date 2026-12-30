import hashlib
import os
import re
from urllib.parse import urlsplit

def on_post_build(config):
    root = config["site_dir"]
    prefix = urlsplit(config.get("site_url") or "/").path
    outdir = os.path.join(root, "assets", "javascripts")
    pattern = re.compile(r"<script>(.*?)</script>", re.S)

    def replace(m):
        body = m.group(1)
        data = body.encode("utf-8")
        name = "inline-" + hashlib.sha256(data).hexdigest()[:16] + ".js"
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(data)
        return '<script src="' + prefix + "assets/javascripts/" + name + '"></script>'

    for dp, dn, fn in os.walk(root):
        for f in fn:
            if f.endswith(".html"):
                p = os.path.join(dp, f)
                with open(p, encoding="utf-8") as fh:
                    s = fh.read()
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(pattern.sub(replace, s))

    # Keep published assets free of developer source maps (which can embed
    # build-machine paths and metadata) and of the Japanese-only search helper;
    # this site is English-only.
    for dp, dn, fn in os.walk(os.path.join(root, "assets")):
        for f in fn:
            p = os.path.join(dp, f)
            if f.endswith(".map") or os.path.relpath(p, root) == os.path.join("assets", "javascripts", "lunr", "tinyseg.js"):
                os.remove(p)
            elif f.endswith((".js", ".css")):
                with open(p, encoding="utf-8") as fh:
                    s = fh.read()
                new = re.sub(r"(?m)^//# sourceMappingURL=.*$|/\*# sourceMappingURL=.*?\*/", "", s)
                if new != s:
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(new)

    # English-only documentation does not load other languages' search stemmers.
    stemmers = os.path.join(root, "assets", "javascripts", "lunr", "min")
    if os.path.isdir(stemmers):
        for name in os.listdir(stemmers):
            os.remove(os.path.join(stemmers, name))
    wordcut = os.path.join(root, "assets", "javascripts", "lunr", "wordcut.js")
    if os.path.exists(wordcut):
        os.remove(wordcut)
