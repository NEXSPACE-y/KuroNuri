use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
use windows::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
    CryptUnprotectMemory,
};
#[cfg(windows)]
use windows::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    SETPROCESSWORKINGSETSIZEEX_FLAGS, SetProcessWorkingSetSizeEx, VirtualAlloc, VirtualFree,
    VirtualLock, VirtualUnlock,
};
#[cfg(windows)]
use windows::Win32::System::Threading::GetCurrentProcess;

#[cfg(not(windows))]
const CRYPTPROTECTMEMORY_BLOCK_SIZE: u32 = 16;

/// CryptProtectMemory + VirtualLock + physical zeroize によるRAM専用保護スロット
struct ProtectedMemorySlot {
    ptr: *mut u8,
    alloc_len: usize,
    plain_len: usize,
    virtual_locked: bool,
}

unsafe impl Send for ProtectedMemorySlot {}
unsafe impl Sync for ProtectedMemorySlot {}

#[cfg(windows)]
unsafe fn try_virtual_lock_with_working_set_expand(
    ptr: *const core::ffi::c_void,
    alloc_len: usize,
) -> bool {
    if VirtualLock(ptr, alloc_len).is_ok() {
        return true;
    }
    let proc = GetCurrentProcess();
    let mut min_ws = 0usize;
    let mut max_ws = 0usize;
    let mut flags = 0u32;
    if GetProcessWorkingSetSizeEx(proc, &mut min_ws, &mut max_ws, &mut flags).as_bool() {
        let bump = alloc_len.max(1024 * 1024);
        let new_min = min_ws.saturating_add(bump);
        let new_max = max_ws.max(new_min.saturating_add(bump));
        if SetProcessWorkingSetSizeEx(
            proc,
            new_min,
            new_max,
            SETPROCESSWORKINGSETSIZEEX_FLAGS(flags),
        )
        .is_ok()
        {
            return VirtualLock(ptr, alloc_len).is_ok();
        }
    }
    false
}

fn hmac_sha256(
    key: &[u8; 32],
    domain: &[u8],
    msg1: &[u8],
    msg2: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut k_ipad = Zeroizing::new([0x36u8; 64]);
    let mut k_opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..32 {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*k_ipad);
    inner.update(domain);
    inner.update(msg1);
    inner.update(msg2);
    let mut inner_hash = inner.finalize_reset();
    inner.update([0u8; 64]);
    let mut wipe_in = inner.finalize_reset();
    wipe_in.as_mut_slice().zeroize();

    let mut outer = Sha256::new();
    outer.update(&*k_opad);
    outer.update(inner_hash.as_slice());
    let mut outer_hash = outer.finalize_reset();
    outer.update([0u8; 64]);
    let mut wipe_out = outer.finalize_reset();
    wipe_out.as_mut_slice().zeroize();

    inner_hash.as_mut_slice().zeroize();
    k_ipad.zeroize();
    k_opad.zeroize();

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&outer_hash);
    outer_hash.as_mut_slice().zeroize();
    out
}

fn compute_keyed_integrity_tag(session_key: &[u8; 32], plain: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(
        session_key,
        b"KURONURI-VAULT-SLOT-V1",
        &(plain.len() as u64).to_le_bytes(),
        plain,
    )
}

/// 独立ページ(VirtualAlloc + VirtualLock)上に確保し、必ず「ゼロ化 -> Unlock -> Free」の順で解放する一時作業バッファ
struct LockedTempBuffer {
    ptr: *mut u8,
    len: usize,
    virtual_locked: bool,
}

impl LockedTempBuffer {
    fn alloc_and_lock(len: usize) -> Result<Self, String> {
        if len == 0 {
            return Err("Vault 一時復号バッファ長が 0 です".to_string());
        }
        #[cfg(windows)]
        let ptr = unsafe {
            let p = VirtualAlloc(None, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if p.is_null() {
                return Err("Vault 一時復号バッファの確保(VirtualAlloc)に失敗しました".to_string());
            }
            p as *mut u8
        };
        #[cfg(not(windows))]
        let ptr = {
            let mut v = vec![0u8; len].into_boxed_slice();
            let p = v.as_mut_ptr();
            std::mem::forget(v);
            p
        };

        #[cfg(windows)]
        let virtual_locked = unsafe {
            try_virtual_lock_with_working_set_expand(ptr as *const core::ffi::c_void, len)
        };
        #[cfg(not(windows))]
        let virtual_locked = false;

        #[cfg(windows)]
        if !virtual_locked {
            unsafe {
                secure_zero_raw(ptr, len);
                let _ = VirtualFree(ptr as *mut core::ffi::c_void, 0, MEM_RELEASE);
            }
            return Err(
                "Vault 一時復号バッファの VirtualLock に失敗したため復号を拒否しました".to_string(),
            );
        }

        Ok(Self {
            ptr,
            len,
            virtual_locked,
        })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    fn as_plain_str(&self, plain_len: usize) -> Result<&str, String> {
        let w = self.as_slice();
        let end = 4usize
            .checked_add(plain_len)
            .filter(|&e| e <= w.len())
            .ok_or_else(|| "Vault 一時復号バッファの範囲外参照です".to_string())?;
        std::str::from_utf8(&w[4..end])
            .map_err(|_| "復号された Vault エントリが UTF-8 ではありません".to_string())
    }
}

impl Drop for LockedTempBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                secure_zero_raw(self.ptr, self.len);
                #[cfg(windows)]
                {
                    if self.virtual_locked {
                        let _ = VirtualUnlock(self.ptr as *const core::ffi::c_void, self.len);
                    }
                    let _ = VirtualFree(self.ptr as *mut core::ffi::c_void, 0, MEM_RELEASE);
                }
                #[cfg(not(windows))]
                {
                    let slice = std::slice::from_raw_parts_mut(self.ptr, self.len);
                    let _ = Box::from_raw(slice as *mut [u8]);
                }
            }
        }
        self.ptr = std::ptr::null_mut();
        self.len = 0;
        self.virtual_locked = false;
    }
}

impl ProtectedMemorySlot {
    fn seal(plain: &[u8], session_key: &[u8; 32]) -> Result<Self, String> {
        let block = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
        let plain_len_u32 = u32::try_from(plain.len())
            .map_err(|_| "Vault エントリ長が u32 を超過しました".to_string())?;
        let needed = 4usize
            .checked_add(plain.len())
            .and_then(|n| n.checked_add(32))
            .ok_or_else(|| "Vault エントリサイズ上限を超過しました".to_string())?;
        let alloc_len = needed
            .div_ceil(block)
            .checked_mul(block)
            .ok_or_else(|| "Vault ブロックサイズ計算がオーバーフローしました".to_string())?;
        let alloc_len_u32 = u32::try_from(alloc_len)
            .map_err(|_| "Vault アロケーション長が u32 を超過しました".to_string())?;

        #[cfg(not(windows))]
        {
            let _ = (plain, session_key, alloc_len_u32, plain_len_u32);
            return Err("Windows 以外の環境では DPAPI/VirtualLock 保護が利用できないため Vault 格納をフェイルクローズしました".to_string());
        }

        #[cfg(windows)]
        {
            let ptr = unsafe {
                let p = VirtualAlloc(None, alloc_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if p.is_null() {
                    return Err("Vault 用保護メモリの確保(VirtualAlloc)に失敗しました".to_string());
                }
                p as *mut u8
            };
            let virtual_locked = unsafe {
                try_virtual_lock_with_working_set_expand(
                    ptr as *const core::ffi::c_void,
                    alloc_len,
                )
            };
            // C-02是正: Windows 上でスワップ禁止(VirtualLock)に失敗した場合はフェイルクローズしてページファイル露出を遮断
            if !virtual_locked {
                unsafe {
                    secure_zero_raw(ptr, alloc_len);
                    let _ = VirtualFree(ptr as *mut core::ffi::c_void, 0, MEM_RELEASE);
                }
                return Err("Vault 用メモリのスワップ禁止(VirtualLock)に失敗したため格納を拒否しました".to_string());
            }

            let mut tag = compute_keyed_integrity_tag(session_key, plain);
            unsafe {
                let buf = std::slice::from_raw_parts_mut(ptr, alloc_len);
                buf.fill(0);
                let len_bytes = plain_len_u32.to_le_bytes();
                buf[..4].copy_from_slice(&len_bytes);
                buf[4..4 + plain.len()].copy_from_slice(plain);
                buf[4 + plain.len()..4 + plain.len() + 32].copy_from_slice(&*tag);
                tag.zeroize();

                if let Err(e) = CryptProtectMemory(
                    ptr as *mut core::ffi::c_void,
                    alloc_len_u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                ) {
                    secure_zero_raw(ptr, alloc_len);
                    let _ = VirtualUnlock(ptr as *const core::ffi::c_void, alloc_len);
                    let _ = VirtualFree(ptr as *mut core::ffi::c_void, 0, MEM_RELEASE);
                    return Err(format!("CryptProtectMemory に失敗しました: {e}"));
                }
            }

            Ok(Self {
                ptr,
                alloc_len,
                plain_len: plain.len(),
                virtual_locked,
            })
        }
    }

    fn locked_page_bytes_for_plain(plain_len: usize) -> Option<usize> {
        let block = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
        let needed = 4usize.checked_add(plain_len)?.checked_add(32)?;
        let alloc_len = needed.div_ceil(block).checked_mul(block)?;
        alloc_len
            .div_ceil(PAGE_SIZE_BYTES)
            .checked_mul(PAGE_SIZE_BYTES)
    }

    /// 独立ロックページの一時バッファへ直接復号し、非ロックヒープへ複製せずに参照を返す
    fn unseal_to_locked_buffer(
        &self,
        session_key: &[u8; 32],
        current_total_locked: usize,
    ) -> Result<(LockedTempBuffer, usize), String> {
        #[cfg(not(windows))]
        {
            let _ = (session_key, current_total_locked);
            return Err("Windows 以外の環境では Vault 復号が許可されていません".to_string());
        }

        #[cfg(windows)]
        {
            if self.ptr.is_null() || self.alloc_len == 0 {
                return Err("Vault スロットは既にゼロクリアされています".to_string());
            }
            let temp_locked_bytes = self
                .alloc_len
                .div_ceil(PAGE_SIZE_BYTES)
                .checked_mul(PAGE_SIZE_BYTES)
                .ok_or_else(|| "Vault 一時ロックサイズ計算がオーバーフローしました".to_string())?;
            if current_total_locked
                .checked_add(temp_locked_bytes)
                .is_none_or(|n| n > MAX_VAULT_LOCKED_BYTES)
            {
                return Err(format!(
                    "Vault 一時復号時の累積 VirtualLock 容量が上限 ({} MB) を超過するため復号を拒否しました",
                    MAX_VAULT_LOCKED_BYTES / (1024 * 1024)
                ));
            }

            let mut work = LockedTempBuffer::alloc_and_lock(self.alloc_len)?;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.ptr,
                    work.as_mut_slice().as_mut_ptr(),
                    self.alloc_len,
                );
                CryptUnprotectMemory(
                    work.as_mut_slice().as_mut_ptr() as *mut core::ffi::c_void,
                    self.alloc_len as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
                .map_err(|e| format!("CryptUnprotectMemory に失敗しました: {e}"))?;
            }
            let stored_len = {
                let w = work.as_slice();
                if w.len() < 4 {
                    return Err("Vault スロットヘッダが破損しています".to_string());
                }
                let stored_len = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as usize;
                let digest_end = 4usize
                    .checked_add(stored_len)
                    .and_then(|n| n.checked_add(32))
                    .ok_or_else(|| "Vault スロット長整合性チェックでオーバーフローしました".to_string())?;
                if stored_len != self.plain_len || digest_end > w.len() {
                    return Err("Vault スロット長整合性チェックに失敗しました".to_string());
                }
                let actual = compute_keyed_integrity_tag(session_key, &w[4..4 + stored_len]);
                let expected = &w[4 + stored_len..digest_end];
                let mut diff = 0u8;
                for (a, b) in actual.iter().zip(expected.iter()) {
                    diff |= a ^ b;
                }
                if diff != 0 {
                    return Err("Vault スロット整合性ダイジェスト検証に失敗しました".to_string());
                }
                let _ = work.as_plain_str(stored_len)?;
                stored_len
            };
            Ok((work, stored_len))
        }
    }

    fn secure_wipe_and_free(&mut self) {
        if !self.ptr.is_null() && self.alloc_len > 0 {
            unsafe {
                secure_zero_raw(self.ptr, self.alloc_len);
                #[cfg(windows)]
                {
                    if self.virtual_locked {
                        let _ = VirtualUnlock(self.ptr as *const core::ffi::c_void, self.alloc_len);
                    }
                    let _ = VirtualFree(self.ptr as *mut core::ffi::c_void, 0, MEM_RELEASE);
                }
                #[cfg(not(windows))]
                {
                    let slice = std::slice::from_raw_parts_mut(self.ptr, self.alloc_len);
                    let _ = Box::from_raw(slice as *mut [u8]);
                }
            }
        }
        self.ptr = std::ptr::null_mut();
        self.alloc_len = 0;
        self.plain_len = 0;
        self.virtual_locked = false;
    }
}

impl Drop for ProtectedMemorySlot {
    fn drop(&mut self) {
        self.secure_wipe_and_free();
    }
}

unsafe fn secure_zero_raw(ptr: *mut u8, len: usize) {
    for offset in 0..len {
        std::ptr::write_volatile(ptr.add(offset), 0);
    }
    compiler_fence(Ordering::SeqCst);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultStats {
    pub entry_count: usize,
    pub virtual_locked_count: usize,
    pub ttl_secs: u64,
    pub remaining_ttl_secs: u64,
    pub wiped_generation: u64,
}

const MAX_VAULT_ENTRIES: usize = 8_192;
const MAX_VAULT_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const PAGE_SIZE_BYTES: usize = 4096;
const MAX_VAULT_LOCKED_BYTES: usize = 64 * 1024 * 1024;
const MAX_UNMASK_INPUT_BYTES: usize = 20 * 1024 * 1024;
const MAX_UNMASK_OUTPUT_BYTES: usize = 20 * 1024 * 1024;
const MAX_UNMASK_REPLACEMENTS: usize = 16_384;
const MAX_UNMASK_MISS_PROBES: usize = 64;
const MAX_TOKEN_RETRIES: usize = 128;

/// RAM 常時暗号化・VirtualLock・TTL・zeroize を備えた要塞化 Vault（ディスク書き出し一切禁止）
pub struct UnmaskVault {
    session_hmac_key: Zeroizing<[u8; 32]>,
    digest_to_token: HashMap<[u8; 32], String>,
    token_to_slot: HashMap<String, ProtectedMemorySlot>,
    total_plain_bytes: usize,
    total_locked_bytes: usize,
    max_slot_locked_bytes: usize,
    ttl: Duration,
    last_activity: Instant,
    wiped_generation: u64,
}

impl Drop for UnmaskVault {
    fn drop(&mut self) {
        self.clear();
        self.session_hmac_key.zeroize();
    }
}

impl UnmaskVault {
    pub fn new(ttl_secs: u64) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        Self {
            session_hmac_key: key,
            digest_to_token: HashMap::new(),
            token_to_slot: HashMap::new(),
            total_plain_bytes: 0,
            total_locked_bytes: 0,
            max_slot_locked_bytes: 0,
            ttl: Duration::from_secs(ttl_secs.max(1)),
            last_activity: Instant::now(),
            wiped_generation: 0,
        }
    }

    pub fn set_ttl_secs(&mut self, ttl_secs: u64) -> bool {
        self.ttl = Duration::from_secs(ttl_secs.max(1));
        self.purge_if_expired()
    }

    fn keyed_digest(&self, plain: &[u8]) -> [u8; 32] {
        *hmac_sha256(
            &*self.session_hmac_key,
            b"KURONURI-VAULT-LOOKUP-V1",
            &(plain.len() as u64).to_le_bytes(),
            plain,
        )
    }

    /// TTL 満了時に格納スロットを物理ゼロクリア・解放する（定期統計取得等から呼び出し可能）
    pub fn purge_if_expired(&mut self) -> bool {
        self.purge_if_expired_at(Instant::now())
    }

    fn purge_if_expired_at(&mut self, now: Instant) -> bool {
        if self.token_to_slot.is_empty() {
            return false;
        }
        if now.saturating_duration_since(self.last_activity) >= self.ttl {
            self.clear();
            true
        } else {
            false
        }
    }

    /// 生文字列を暗号化格納し、予測不能トークン `[KN:xxxxxx]` を返す（同一セッション内同一文字列は同一トークン）
    pub fn store_or_get_token(&mut self, secret_plain: &str) -> Result<String, String> {
        self.store_or_get_token_at(secret_plain, Instant::now())
    }

    /// 検証用・時刻注入対応の格納処理
    pub fn store_or_get_token_at(
        &mut self,
        secret_plain: &str,
        now: Instant,
    ) -> Result<String, String> {
        self.purge_if_expired_at(now);

        if secret_plain.len() > MAX_UNMASK_OUTPUT_BYTES {
            return Err(format!(
                "Vault 単一エントリサイズが復元上限 ({} MB) を超えているため拒否しました",
                MAX_UNMASK_OUTPUT_BYTES / (1024 * 1024)
            ));
        }

        let digest = self.keyed_digest(secret_plain.as_bytes());
        if let Some(existing_token) = self.digest_to_token.get(&digest).cloned() {
            self.last_activity = now;
            return Ok(existing_token);
        }

        if self.token_to_slot.len() >= MAX_VAULT_ENTRIES {
            return Err(format!(
                "Vault の保持エントリ数が上限 ({MAX_VAULT_ENTRIES} 件) に達しました。クリアしてから再実行してください"
            ));
        }
        let next_total = self
            .total_plain_bytes
            .checked_add(secret_plain.len())
            .filter(|&n| n <= MAX_VAULT_TOTAL_BYTES)
            .ok_or_else(|| {
                format!(
                    "Vault の総保持容量が上限 ({} MB) を超えます。クリアしてから再実行してください",
                    MAX_VAULT_TOTAL_BYTES / (1024 * 1024)
                )
            })?;

        let mut token = None;
        for _ in 0..MAX_TOKEN_RETRIES {
            let mut rnd = [0u8; 4];
            OsRng.fill_bytes(&mut rnd);
            let candidate = format!("[KN:{:02x}{:02x}{:02x}]", rnd[0], rnd[1], rnd[2]);
            if !self.token_to_slot.contains_key(&candidate) {
                token = Some(candidate);
                break;
            }
        }
        let token = token.ok_or_else(|| {
            "トークン生成の衝突が上限に達しました。Vault をクリアしてください".to_string()
        })?;

        let slot_locked_bytes = ProtectedMemorySlot::locked_page_bytes_for_plain(secret_plain.len())
            .ok_or_else(|| "Vault ページロックサイズ計算がオーバーフローしました".to_string())?;
        let next_locked = self
            .total_locked_bytes
            .checked_add(slot_locked_bytes)
            .ok_or_else(|| "Vault 累積 VirtualLock 容量計算がオーバーフローしました".to_string())?;
        let next_max_slot_locked = self.max_slot_locked_bytes.max(slot_locked_bytes);
        if next_locked
            .checked_add(next_max_slot_locked)
            .is_none_or(|n| n > MAX_VAULT_LOCKED_BYTES)
        {
            return Err(format!(
                "Vault の累積 VirtualLock 容量（復号一時領域含む）が上限 ({} MB) を超えます。クリアしてから再実行してください",
                MAX_VAULT_LOCKED_BYTES / (1024 * 1024)
            ));
        }

        let slot = ProtectedMemorySlot::seal(secret_plain.as_bytes(), &*self.session_hmac_key)?;
        self.last_activity = now;
        self.total_plain_bytes = next_total;
        self.total_locked_bytes = next_locked;
        self.max_slot_locked_bytes = next_max_slot_locked;
        self.digest_to_token.insert(digest, token.clone());
        self.token_to_slot.insert(token.clone(), slot);
        Ok(token)
    }

    /// トークンを含むテキストを復元する（置換の一瞬だけロックページへ復号し、非ロックヒープにはキャッシュしない）
    pub fn unmask_text(&mut self, masked_text: &str) -> Result<Zeroizing<String>, String> {
        self.unmask_text_at(masked_text, Instant::now())
    }

    /// 検証用・時刻注入対応のアンマスク処理
    pub fn unmask_text_at(
        &mut self,
        masked_text: &str,
        now: Instant,
    ) -> Result<Zeroizing<String>, String> {
        if self.purge_if_expired_at(now) {
            return Err("Vault の有効期限(TTL)が切れたため、メモリを消去しました".to_string());
        }
        if self.token_to_slot.is_empty() {
            return Err("Vault が空のため復元できるトークンがありません".to_string());
        }

        if masked_text.len() > MAX_UNMASK_INPUT_BYTES {
            return Err(format!(
                "アンマスク入力テキストが上限 ({} MB) を超えています",
                MAX_UNMASK_INPUT_BYTES / (1024 * 1024)
            ));
        }

        // 1パス目で復元後総バイト長・置換回数・不一致トークン探索回数を厳密算出（O(N)）
        let add_checked_len = |acc: &mut usize, inc: usize| -> Result<(), String> {
            *acc = acc
                .checked_add(inc)
                .filter(|&n| n <= MAX_UNMASK_OUTPUT_BYTES)
                .ok_or_else(|| {
                    format!(
                        "アンマスク後のテキストサイズが上限 ({} MB) を超えています",
                        MAX_UNMASK_OUTPUT_BYTES / (1024 * 1024)
                    )
                })?;
            Ok(())
        };
        let mut exact_len = 0usize;
        let mut scan_cursor = 0usize;
        let mut planned_replacements = 0usize;
        let mut miss_probes = 0usize;
        while scan_cursor < masked_text.len() {
            if let Some(rel_start) = masked_text[scan_cursor..].find("[KN:") {
                let tok_start = scan_cursor + rel_start;
                add_checked_len(&mut exact_len, tok_start - scan_cursor)?;
                if let Some(tok_slice) = fixed_token_slice(masked_text, tok_start) {
                    if let Some(slot) = self.token_to_slot.get(tok_slice) {
                        planned_replacements += 1;
                        if planned_replacements > MAX_UNMASK_REPLACEMENTS {
                            return Err(format!(
                                "1回のアンマスクにおけるトークン置換回数が上限 ({MAX_UNMASK_REPLACEMENTS} 件) を超えています"
                            ));
                        }
                        add_checked_len(&mut exact_len, slot.plain_len)?;
                        scan_cursor = tok_start + 11;
                    } else {
                        miss_probes += 1;
                        if miss_probes > MAX_UNMASK_MISS_PROBES {
                            return Err(
                                "未登録トークンの照合回数が上限を超えたためアンマスクを拒否しました"
                                    .to_string(),
                            );
                        }
                        add_checked_len(&mut exact_len, 4)?;
                        scan_cursor = tok_start + 4;
                    }
                } else {
                    add_checked_len(&mut exact_len, 4)?;
                    scan_cursor = tok_start + 4;
                }
            } else {
                add_checked_len(&mut exact_len, masked_text.len() - scan_cursor)?;
                break;
            }
        }

        if planned_replacements == 0 {
            return Err("一致する有効なトークンが見つかりませんでした（期限切れまたは消去済み）".to_string());
        }

        let mut out = Zeroizing::new(String::with_capacity(exact_len));
        let mut last_unsealed: Option<(&str, LockedTempBuffer, usize)> = None;
        let mut cursor = 0usize;
        while cursor < masked_text.len() {
            if let Some(rel_start) = masked_text[cursor..].find("[KN:") {
                let tok_start = cursor + rel_start;
                out.push_str(&masked_text[cursor..tok_start]);
                if let Some(tok_slice) = fixed_token_slice(masked_text, tok_start)
                    .filter(|c| self.token_to_slot.contains_key(*c))
                {
                    let reuse = last_unsealed.as_ref().is_some_and(|(t, _, _)| *t == tok_slice);
                    if !reuse {
                        drop(last_unsealed.take());
                        let slot = &self.token_to_slot[tok_slice];
                        let (buf, plain_len) = slot.unseal_to_locked_buffer(
                            &*self.session_hmac_key,
                            self.total_locked_bytes,
                        )?;
                        last_unsealed = Some((tok_slice, buf, plain_len));
                    }
                    if let Some((_, ref buf, plain_len)) = last_unsealed {
                        out.push_str(buf.as_plain_str(plain_len)?);
                    }
                    cursor = tok_start + 11;
                } else {
                    // 不一致の擬似トークン("[KN:メモ [KN:xxxxxx]" 等)で後続の正規トークンを跨がないよう4バイトのみ進める
                    out.push_str("[KN:");
                    cursor = tok_start + 4;
                }
            } else {
                out.push_str(&masked_text[cursor..]);
                break;
            }
        }

        drop(last_unsealed);
        self.last_activity = now;
        Ok(out)
    }

    pub fn clear(&mut self) {
        for (mut tok_key, mut slot) in self.token_to_slot.drain() {
            tok_key.zeroize();
            slot.secure_wipe_and_free();
        }
        self.token_to_slot = HashMap::new();
        for (mut digest_key, mut tok_val) in self.digest_to_token.drain() {
            digest_key.zeroize();
            tok_val.zeroize();
        }
        self.digest_to_token = HashMap::new();
        self.total_plain_bytes = 0;
        self.total_locked_bytes = 0;
        self.max_slot_locked_bytes = 0;
        self.last_activity = Instant::now();
        // セッション鍵も更新して過去のダイジェストを無効化
        self.session_hmac_key.zeroize();
        OsRng.fill_bytes(&mut *self.session_hmac_key);
        self.wiped_generation = self.wiped_generation.saturating_add(1);
    }

    pub fn stats(&self) -> VaultStats {
        self.stats_at(Instant::now())
    }

    /// 検証用・時刻注入対応の Vault 統計取得（1秒未満の残存時間は切り上げて 1 秒と扱う）
    pub fn stats_at(&self, now: Instant) -> VaultStats {
        let elapsed = now.saturating_duration_since(self.last_activity);
        let rem_dur = self.ttl.saturating_sub(elapsed);
        let remaining = if rem_dur.is_zero() {
            0
        } else {
            rem_dur
                .as_secs()
                .saturating_add(u64::from(rem_dur.subsec_nanos() > 0))
        };
        let virtual_locked_count = self
            .token_to_slot
            .values()
            .filter(|s| s.virtual_locked)
            .count();
        VaultStats {
            entry_count: self.token_to_slot.len(),
            virtual_locked_count,
            ttl_secs: self.ttl.as_secs(),
            remaining_ttl_secs: if self.token_to_slot.is_empty() { 0 } else { remaining },
            wiped_generation: self.wiped_generation,
        }
    }
}

fn fixed_token_slice(text: &str, tok_start: usize) -> Option<&str> {
    let end = tok_start.checked_add(11)?;
    let bytes = text.as_bytes();
    if end > bytes.len() || &bytes[tok_start..tok_start + 4] != b"[KN:" || bytes[tok_start + 10] != b']'
    {
        return None;
    }
    if bytes[tok_start + 4..tok_start + 10]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        Some(&text[tok_start..end])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t06_vault_encrypts_restores_and_wipes_on_ttl_and_clear() {
        let mut vault = UnmaskVault::new(600);
        let secret = "sk-live-super-secret-99887766";
        let tok1 = vault.store_or_get_token(secret).expect("store secret");
        let tok2 = vault.store_or_get_token(secret).expect("same secret same token");
        assert_eq!(tok1, tok2);
        assert!(tok1.starts_with("[KN:") && tok1.ends_with(']'));
        assert_eq!(vault.stats().virtual_locked_count, 1);

        // スロットの保護メモリが平文生文字列のまま置かれていないことを検証
        let slot = vault.token_to_slot.get(&tok1).expect("slot exists");
        unsafe {
            let mem_slice = std::slice::from_raw_parts(slot.ptr, slot.alloc_len);
            assert!(
                !mem_slice.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "RAM上のVaultスロットに平文が露出しています"
            );
        }

        // secure_zero_raw が実バイトを物理ゼロクリアすることを直接検証
        let mut raw_probe = vec![0xAAu8; 64];
        unsafe {
            secure_zero_raw(raw_probe.as_mut_ptr(), raw_probe.len());
        }
        assert!(raw_probe.iter().all(|&b| b == 0), "物理ゼロクリアが不完全です");

        // 正常アンマスク復元（偽の "[KN:" が手前にあっても後続の正規トークンを取りこぼさない #8）
        let masked = format!("キーは [KN:メモ {tok1} です");
        let restored = vault.unmask_text(&masked).expect("unmask");
        assert_eq!(restored.as_str(), format!("キーは [KN:メモ {secret} です"));

        // TTL超過による自動消去＆復元不能確認
        let expired_time = Instant::now() + Duration::from_secs(601);
        assert!(vault.unmask_text_at(&masked, expired_time).is_err());
        assert_eq!(vault.stats().entry_count, 0);
        assert_eq!(vault.stats().virtual_locked_count, 0);
        assert!(vault.stats().wiped_generation >= 1);

        // 再格納 → unmask を呼ばずとも purge_if_expired_at のみで TTL 満了時に物理解放されること
        let _tok_ttl = vault.store_or_get_token("AutoPurgeSecret!456").expect("store ttl");
        let gen_before = vault.stats().wiped_generation;
        assert!(vault.purge_if_expired_at(Instant::now() + Duration::from_secs(601)));
        assert_eq!(vault.stats().entry_count, 0);
        assert_eq!(vault.stats().virtual_locked_count, 0);
        assert!(vault.stats().wiped_generation > gen_before);

        // 再格納 → 手動クリア後の復元不能とゼロクリア確認
        let tok3 = vault.store_or_get_token("AnotherSecret!123").expect("re-store");
        let masked3 = format!("値={tok3}");
        vault.clear();
        assert_eq!(vault.stats().entry_count, 0);
        assert!(vault.unmask_text(&masked3).is_err());
    }

    #[test]
    fn r10_two_pass_exact_capacity_restores_multiple_long_secrets_without_reallocation() {
        let mut vault = UnmaskVault::new(600);
        let s1 = "taro.yamada@example.co.jp-very-long-secret-01";
        let s2 = "sk-proj-abcDEF1234567890xyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let t1 = vault.store_or_get_token(s1).expect("store s1");
        let t2 = vault.store_or_get_token(s2).expect("store s2");
        let masked = format!("first=[KN:fake {t1} second={t2} tail=[KN:");
        let restored = vault.unmask_text(&masked).expect("two pass restore");
        assert_eq!(
            restored.as_str(),
            format!("first=[KN:fake {s1} second={s2} tail=[KN:")
        );
    }

    #[test]
    fn r14_vault_blocks_unmask_amplification_and_enforces_limits() {
        let mut vault = UnmaskVault::new(600);
        let chunk = "A".repeat(100_000);
        let tok = vault.store_or_get_token(&chunk).expect("store 100KB");

        // 210回繰り返し (21MB > 20MB上限) の展開増幅を拒否できること
        let bomb = tok.repeat(210);
        assert!(bomb.len() < 3_000);
        let err = vault
            .unmask_text(&bomb)
            .expect_err("amplification bomb must be rejected");
        assert!(err.contains("上限"));

        // 入力自体が 20MB を超える場合も拒否
        let huge_input = "x".repeat(MAX_UNMASK_INPUT_BYTES + 1);
        assert!(vault.unmask_text(&huge_input).is_err());

        // Vault 総容量上限 (32MB) の検証
        vault.clear();
        let half_plus = "B".repeat(17 * 1024 * 1024);
        assert!(vault.store_or_get_token(&half_plus).is_ok());
        let second = "C".repeat(17 * 1024 * 1024);
        assert!(vault.store_or_get_token(&second).is_err());

        // エントリ数上限 (8192件) の検証
        vault.clear();
        for i in 0..MAX_VAULT_ENTRIES {
            let s = format!("sec-{i}");
            vault.store_or_get_token(&s).expect("within entry limit");
        }
        assert!(vault.store_or_get_token("sec-overflow").is_err());
    }

    #[test]
    fn r16_03_unmask_handles_pathological_kn_prefix_in_linear_time() {
        let mut vault = UnmaskVault::new(600);
        let tok = vault.store_or_get_token("secret-value").expect("store");
        let prefix = "[KN:".repeat(250_000);
        let input = format!("{prefix}{tok}");
        let started = Instant::now();
        let restored = vault.unmask_text(&input).expect("linear unmask");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "O(N^2) regression: elapsed={elapsed:?}"
        );
        assert_eq!(restored.as_str(), format!("{prefix}secret-value"));
    }

    #[test]
    fn r16_20_failed_store_does_not_extend_vault_ttl() {
        let mut vault = UnmaskVault::new(10);
        let t0 = Instant::now();
        let tok = vault
            .store_or_get_token_at("secret-initial", t0)
            .expect("initial store succeeds");

        // 期限切れ1秒前に上限超過の保存を失敗させる
        let t1 = t0 + Duration::from_secs(9);
        let oversized = "X".repeat(MAX_VAULT_TOTAL_BYTES + 1);
        assert!(
            vault.store_or_get_token_at(&oversized, t1).is_err(),
            "oversized store must fail"
        );

        // 失敗操作で TTL が延長されていなければ、t0 + 11s で期限切れになるはず
        let t2 = t0 + Duration::from_secs(11);
        let err = vault
            .unmask_text_at(&tok, t2)
            .expect_err("failed store must not extend Vault TTL");
        assert!(err.contains("TTL"), "err={err}");
    }

    #[test]
    fn r18_43_remaining_ttl_secs_rounds_up_subsecond_remainder() {
        let mut vault = UnmaskVault::new(1);
        let t0 = Instant::now();
        vault
            .store_or_get_token_at("short-lived-secret", t0)
            .expect("store secret");

        assert_eq!(
            vault.stats_at(t0 + Duration::from_millis(5)).remaining_ttl_secs,
            1
        );
        assert_eq!(
            vault
                .stats_at(t0 + Duration::from_millis(999))
                .remaining_ttl_secs,
            1
        );
        assert_eq!(
            vault
                .stats_at(t0 + Duration::from_millis(1000))
                .remaining_ttl_secs,
            0
        );
        assert_eq!(
            vault
                .stats_at(t0 + Duration::from_millis(1001))
                .remaining_ttl_secs,
            0
        );
    }

    #[test]
    fn r25_aud_vault_integrity_digest_locked_bytes_and_set_ttl_purge() {
        let mut vault = UnmaskVault::new(600);
        let tok = vault
            .store_or_get_token("VaultIntegritySecret-01")
            .expect("store secret");
        assert!(vault.total_locked_bytes >= PAGE_SIZE_BYTES);

        // 改ざんされた暗号化領域では長さが一致しても復号/整合性検証が拒否されること
        if let Some(slot) = vault.token_to_slot.get_mut(&tok) {
            unsafe {
                let first = std::ptr::read_volatile(slot.ptr);
                std::ptr::write_volatile(slot.ptr, first ^ 0xFF);
            }
        }
        assert!(
            vault.unmask_text(&tok).is_err(),
            "tampered slot must fail integrity verification"
        );
        vault.clear();
        assert_eq!(vault.total_locked_bytes, 0);

        // set_ttl_secs(1) を期限経過後に呼ぶと即時 purge されること
        let old = Instant::now() - Duration::from_secs(5);
        let _t2 = vault
            .store_or_get_token_at("ExpiredAfterShrink", old)
            .expect("store at old time");
        vault.last_activity = old;
        assert!(vault.set_ttl_secs(1));
        assert_eq!(vault.stats().entry_count, 0);
        assert_eq!(vault.total_locked_bytes, 0);
    }

    #[test]
    fn r30_aud2_vault_locked_temp_caps_cache_ttl_and_empty_state() {
        // [B-L01]: 空 Vault は TTL 経過時刻でも「Vault が空」エラーになり TTL 誤報しないこと
        let mut empty_vault = UnmaskVault::new(1);
        let later = Instant::now() + Duration::from_secs(60);
        assert!(!empty_vault.purge_if_expired_at(later));
        let err_empty = empty_vault
            .unmask_text_at("[KN:010203]", later)
            .expect_err("empty vault must fail");
        assert!(err_empty.contains("空"), "err={err_empty}");

        // [B-M02]: 単一エントリが復元上限 (20MB) を超える場合は格納を拒否すること
        let over_unmask_cap = "Z".repeat(MAX_UNMASK_OUTPUT_BYTES + 1);
        assert!(
            empty_vault.store_or_get_token(&over_unmask_cap).is_err(),
            "entry larger than MAX_UNMASK_OUTPUT_BYTES must be rejected"
        );

        // [B-M03]: 反復トークン置換上限・キャッシュ復号の検証
        let mut vault = UnmaskVault::new(600);
        let tok = vault.store_or_get_token("S").expect("store 1-byte secret");
        let rep_ok = tok.repeat(1000);
        let res_ok = vault.unmask_text(&rep_ok).expect("1000 repeats succeed");
        assert_eq!(res_ok.as_str(), "S".repeat(1000));

        let rep_over = tok.repeat(MAX_UNMASK_REPLACEMENTS + 1);
        let err_rep = vault
            .unmask_text(&rep_over)
            .expect_err("excessive token replacements must be rejected");
        assert!(err_rep.contains("置換回数"), "err={err_rep}");

        // clear() が基準時刻を更新するため、過去時刻作成 Vault を clear した後の格納が誤消去されないこと
        vault.last_activity = Instant::now() - Duration::from_secs(10_000);
        vault.clear();
        let fresh_tok = vault.store_or_get_token("AfterClear").expect("fresh after clear");
        assert_eq!(vault.unmask_text(&fresh_tok).expect("unmask fresh").as_str(), "AfterClear");
    }

    #[test]
    fn r36_aud3_vault_hmac_lock_budget_miss_limit_and_time() {
        // [B-L1]: compute_keyed_integrity_tag と keyed_digest のドメイン分離
        let mut vault = UnmaskVault::new(600);
        let payload = b"InnerPayload1234";
        let mut domain_colliding = Vec::new();
        domain_colliding.extend_from_slice(b"KURONURI-VAULT-SLOT-V1");
        domain_colliding.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        domain_colliding.extend_from_slice(payload);
        let slot_tag = compute_keyed_integrity_tag(&*vault.session_hmac_key, payload);
        let lookup_digest = vault.keyed_digest(&domain_colliding);
        assert_ne!(*slot_tag, lookup_digest, "HMAC domains must not collide");

        // [B-L2]: 逆行時刻 now < last_activity でもパニックせず false を返すこと
        let future = Instant::now() + Duration::from_secs(120);
        let _tok_anchor = vault.store_or_get_token_at("AnchorSecret", future).expect("store future");
        assert!(!vault.purge_if_expired_at(Instant::now()));

        // [B-M2]: 未登録トークンの連続照合 (miss_probes > 64) を拒否し、擬似プレフィックスは許容すること
        let valid_tok = vault.store_or_get_token("ProbeTarget").expect("store probe target");
        let fake_prefix_ok = format!("{}{}", "[KN:メモ ".repeat(100), valid_tok);
        assert!(vault.unmask_text(&fake_prefix_ok).is_ok());

        let mut brute = String::new();
        for i in 0..=MAX_UNMASK_MISS_PROBES {
            brute.push_str(&format!("[KN:{:06x}]", i));
        }
        brute.push_str(&valid_tok);
        let err_miss = vault.unmask_text(&brute).expect_err("excess miss probes must fail closed");
        assert!(err_miss.contains("未登録トークン"), "err={err_miss}");

        // [B-M1]: 多数の異なるトークンを含む入力の線形時間復元
        vault.clear();
        let mut multi_toks = Vec::new();
        let mut multi_input = String::new();
        for i in 0..200 {
            let s = format!("MultiSecretValue_{i:04}");
            let t = vault.store_or_get_token(&s).expect("store multi");
            multi_input.push_str(&t);
            multi_input.push(' ');
            multi_toks.push((t, s));
        }
        let multi_out = vault.unmask_text(&multi_input).expect("unmask 200 distinct tokens");
        for (_, s) in &multi_toks {
            assert!(multi_out.contains(s));
        }

        // [B-H2]: 一時復号ロック分を含めて格納上限を守るため、格納済みエントリがセルフロックアウトしないこと
        vault.clear();
        let big_20mb = "B".repeat(20 * 1024 * 1024);
        let tok_20mb = vault.store_or_get_token(&big_20mb).expect("store 20MB entry");
        let chunk_8mb = "C".repeat(8 * 1024 * 1024);
        // 合計 32MB の総平文制限まではあと 12MB あるが、20MB+8MB(+8MB)+20MB一時ロック <= 64MB 判定で過剰格納が事前拒否される
        let tok_8mb = vault.store_or_get_token(&chunk_8mb).expect("store 8MB chunk (28MB + 20MB temp <= 64MB)");
        let chunk_4mb = "D".repeat(4 * 1024 * 1024);
        // 総平文は 32MB 以内だが 20+8+4(+headers)+20一時 <= 52.xMB でまだ入るなら復号も通ること、上限超過は必ず拒否されること
        let _ = vault.store_or_get_token(&chunk_4mb);
        let restored_20 = vault.unmask_text(&tok_20mb).expect("stored 20MB entry must never self-lockout");
        assert_eq!(restored_20.len(), 20 * 1024 * 1024);
        let restored_8 = vault.unmask_text(&tok_8mb).expect("stored 8MB entry must unmask cleanly");
        assert_eq!(restored_8.len(), 8 * 1024 * 1024);
    }
}
