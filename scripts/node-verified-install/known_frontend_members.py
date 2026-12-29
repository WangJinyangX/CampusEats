"""Exact official archive member pairs: preserve both original names and verify identical bytes."""
import hashlib
DUPLICATES={
 ("@rollup/pluginutils","5.1.0","5d321638f3dca6fc8a23a2f5347a34945942cb39d41323e63d8d667372a93d50d8ba51d24efc9e2cd556d344132c80053614779189c94d01de1aa5383379f4f6"):("dist/cjs/index.js",14551,"f3ab4ecc4121bfb9216d375ac15faf19bed45a354c1b4c62cbfa9545366f21f8"),
 ("agent-base","7.1.4","32703e613f1fc1f24f801c779bad0c36a6a49b7d173a4c88a07d72ea1b9342f0b43f0646ee48bc35a70b05cacf6cda28f2f119cbb269ba4efe8cc3be094a2f4d"):("dist/index.js",7324,"c6503bd5e007db8b73fedf07b6eaaf4a94d5541953f0d06c8a17d1644c29a0c5"),
 ("hookable","5.5.3","61cf8141ef12be85c7d7ae3741ecf5cea2d199b039ac22feb129a4e93568b342d655f34807b3c69dc76521defb5b32c648807929a5a04da353b3694d54423a55"):("dist/index.cjs",8478,"79ac2fba52176e3d435ce088fac334f6213fa420c09a2b9ffd83eb06f46bb000"),
 ("https-proxy-agent","7.0.6","bcaf4fe7f8947dd97de4023e255c94b88715b5de287efb6b3abdc736d336cb10bd6e731b11da77c74d4e8503678dbf082588b7f159531379815f071fbf2c2e4b"):("dist/index.js",7451,"30165586fac3becbc9dbf2b7b5bdaa802a77ac34af9926208f6e94a3bd87ef31"),
}
def paired(t,members,expect):
    if expect is None:return members,[]
    rel,num,digest=expect
    names=["package/./"+rel,"package/"+rel]; entries=[]
    for key in names:
        hits=[m for m in members if m.name==key]
        if len(hits)!=1:raise ValueError("Missing or repeated original archive member")
        member=hits[0]
        if not member.isfile() or member.mode!=0o644 or member.size!=num:raise ValueError("Changed type, mode or size in paired archive members")
        with t.extractfile(member) as f:
            if hashlib.file_digest(f,"sha256").hexdigest()!=digest:raise ValueError("Paired archive member hash mismatch")
        entries.append(member)
    return [m for m in members if m is not entries[0]],[{"originalNames":names,"physicalMember":rel,"sha256":digest,"bytes":num,"mode":"0644"}]
