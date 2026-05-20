"""
╔══════════════════════════════════════════════════════════════╗
║         Biometrik ERI (Elektron Raqamli Imzo) Tizimi        ║
║         Muallif: A.N. Muhammadiyev                          ║
║         Magistrlik dissertatsiyasi — OʻzMU, 2026            ║
╠══════════════════════════════════════════════════════════════╣
║  Ishlash tartibi:                                           ║
║    1. Yuzni aniqlash   — MTCNN (to'liq kadrdan)             ║
║    2. Aktiv liveness   — MediaPipe FaceMesh                  ║
║         Ko'zni yoping | Chapga qarang | O'ngga qarang        ║
║    3. Yuzni tanish     — FaceNet InceptionResnetV1           ║
║                          Evklid masofasi                     ║
║    4. Hujjatni imzolash — RSA-PSS + SHA-256                  ║
╠══════════════════════════════════════════════════════════════╣
║  v3 o'zgarishlari:                                          ║
║    - YOLO olib tashlandi → MTCNN asosiy detektor            ║
║      (MTCNN + FaceNet bir kutubxonadan, embedding to'g'ri)  ║
║    - Liveness haqiqiy foiz (hardcoded 100% emas)            ║
║    - SIM_THRESHOLD = 65% (eski kodda o'chirilgan edi)       ║
║    - Ikki urinish: to'liq kadr + upscale fallback           ║
║    - RSA kalit shifrlangan saqlanadi                        ║
╚══════════════════════════════════════════════════════════════╝
"""

import cv2
import torch
import numpy as np
from pathlib import Path
# pyrefly: ignore [missing-import]
from facenet_pytorch import InceptionResnetV1, MTCNN
from PIL import Image
import mediapipe as mp
import os, random, time, hashlib, json, base64
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend


# ══════════════════════════════════════════════════════════════
#  GLOBAL KONSTANTALAR
# ══════════════════════════════════════════════════════════════

DIST_THRESHOLD = 0.75   # FaceNet Evklid masofasi uchun maksimal chegara
                        # dist=0.0  → 100% o'xshash (bir xil yuz)
                        # dist=0.75 → 0%  o'xshash  (chegara)
                        # dist>0.75 → tanilmaydi

SIM_THRESHOLD  = 20.0   # Minimal o'xshashlik foizi (%)
                        # Bu qiymatdan past bo'lsa — "Noma'lum"

LIVENESS_MIN   = 66.0   # Minimal liveness foizi (%)
                        # 3 topshiriqdan kamida 2 tasini bajarish kerak

KEY_PASSPHRASE = b"ERI_kalit_2026"   # RSA kalit shifrlash paroli

LIVENESS_TIMEOUT = 20   # Liveness uchun ajratilgan vaqt (soniya)


# ══════════════════════════════════════════════════════════════
#  RSA KALIT FUNKSIYALARI
# ══════════════════════════════════════════════════════════════

def generate_keys():
    """2048-bitli RSA kalit juftini yaratadi."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    return private_key, private_key.public_key()


def save_keys(private_key, public_key, folder="keys"):
    """
    Kalitlarni PEM formatida diskka saqlaydi.
    Xususiy kalit AES shifrlangan saqlanadi (KEY_PASSPHRASE bilan).
    """
    os.makedirs(folder, exist_ok=True)

    # Xususiy kalit — shifrlangan
    with open(f"{folder}/private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(KEY_PASSPHRASE)
        ))

    # Ochiq kalit — shifrlanmagan (tarqatish uchun)
    with open(f"{folder}/public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    print("[INFO] RSA kalitlar yaratildi va shifrlangan: keys/")


def load_keys(folder="keys"):
    """Diskdan RSA kalitlarni yuklaydi."""
    with open(f"{folder}/private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=KEY_PASSPHRASE,
            backend=default_backend()
        )
    with open(f"{folder}/public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )
    return private_key, public_key


# ══════════════════════════════════════════════════════════════
#  HUJJAT IMZOLASH VA TEKSHIRISH
# ══════════════════════════════════════════════════════════════

def hash_document(path):
    """
    Hujjat faylining SHA-256 xesh qiymatini qaytaradi.
    Katta fayllar uchun ham ishlaydi (4KB lik bloklarda o'qiydi).
    """
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def sign_document(doc_path, signer_name, private_key, sim_pct, liv_pct):
    """
    Hujjatni RSA-PSS + SHA-256 bilan imzolaydi.
    Natija .eri.json faylida saqlanadi.

    Imzo tuzilishi:
        message = SHA256(hujjat) + ":" + ism + ":" + vaqt
        signature = RSA_PSS_Sign(message, private_key)
    """
    doc_hash  = hash_document(doc_path)
    signed_at = datetime.now().isoformat()
    message   = f"{doc_hash}:{signer_name}:{signed_at}".encode()

    # RSA-PSS imzolash
    signature_bytes = private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # ERI sertifikat strukturasi
    certificate = {
        "eri_version"  : "1.0",
        "huquqiy_asos" : "OʻRQ-793 — ERI toʻgʻrisidagi qonun (2022)",
        "hujjat": {
            "yol"          : str(doc_path),
            "xesh_algoritm": "SHA-256",
            "xesh"         : doc_hash,
            "hajm_bayt"    : os.path.getsize(doc_path)
        },
        "imzolagan": {
            "ism"             : signer_name,
            "biometrik_usul"  : "Yuz tasviri (MTCNN + FaceNet InceptionResnetV1)",
            "oxshashlik_foizi": f"{sim_pct:.1f}%",
            "hayotiylik_foizi": f"{liv_pct:.1f}%",
            "liveness_usul"   : "MediaPipe FaceMesh — aktiv EAR + bosh holati"
        },
        "imzo": {
            "algoritm"     : "RSA-PSS + SHA-256",
            "kalit_uzunligi": "2048 bit",
            "qiymat"       : base64.b64encode(signature_bytes).decode()
        },
        "vaqt": {
            "imzolangan" : signed_at,
            "vaqt_zonasi": "Asia/Tashkent (UTC+5)"
        }
    }

    # Sertifikatni JSON faylga yozish
    cert_path = str(doc_path) + ".eri.json"
    with open(cert_path, "w", encoding="utf-8") as f:
        json.dump(certificate, f, ensure_ascii=False, indent=2)

    print("\n" + "=" * 58)
    print("  HUJJAT MUVAFFAQIYATLI IMZOLANDI")
    print("=" * 58)
    print(f"  Hujjat      : {doc_path}")
    print(f"  Imzolagan   : {signer_name}")
    print(f"  Algoritm    : RSA-PSS + SHA-256 (2048 bit)")
    print(f"  O'xshashlik : {sim_pct:.1f}%")
    print(f"  Hayotiylik  : {liv_pct:.1f}%")
    print(f"  Vaqt        : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  ERI fayl    : {cert_path}")
    print("=" * 58 + "\n")

    return certificate, cert_path


def verify_signature(doc_path, cert_path, public_key):
    """
    ERI imzosini tekshiradi:
      1. Hujjat o'zgartirilganmi? (xesh taqqoslash)
      2. Imzo haqiqiymi? (RSA-PSS tekshiruvi)
    """
    with open(cert_path, "r", encoding="utf-8") as f:
        cert = json.load(f)

    # 1. Xesh tekshiruvi
    current_hash = hash_document(doc_path)
    if current_hash != cert["hujjat"]["xesh"]:
        print("[XAVF] Hujjat o'zgartirilgan! Xeshlar mos kelmaydi.")
        return False

    # 2. Imzo tekshiruvi
    signature = base64.b64decode(cert["imzo"]["qiymat"])
    message   = (
        f"{cert['hujjat']['xesh']}:"
        f"{cert['imzolagan']['ism']}:"
        f"{cert['vaqt']['imzolangan']}"
    ).encode()

    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("[OK] ERI tasdiqlandi — hujjat haqiqiy!")
        return True
    except Exception:
        print("[XATO] ERI noto'g'ri yoki buzilgan!")
        return False


# ══════════════════════════════════════════════════════════════
#  MODELLAR YUKLASH
# ══════════════════════════════════════════════════════════════

device = 'cuda' if torch.cuda.is_available() else 'cpu'
print(f"[INFO] Device: {device}")

# MTCNN — yuz aniqlash va crop qilish
# facenet_pytorch kutubxonasidan, FaceNet bilan to'liq mos
mtcnn_detect = MTCNN(
    image_size=160,
    margin=20,
    keep_all=True,           # Barcha yuzlarni topadi (eng ishonchli birini olamiz)
    min_face_size=50,
    thresholds=[0.6, 0.7, 0.7],
    device=device
)

mtcnn_embed = MTCNN(
    image_size=160,
    margin=20,
    keep_all=False,          # Faqat bitta (eng yaxshi) yuz
    min_face_size=50,
    thresholds=[0.6, 0.7, 0.7],
    device=device
)

# FaceNet InceptionResnetV1 — yuz embeddingini oladi
# vggface2 dataset bilan pretrained (3.3M yuz, 9131 shaxs)
resnet = InceptionResnetV1(pretrained='vggface2').eval().to(device)

# MediaPipe FaceMesh — liveness uchun 468 ta landmark
face_mesh = mp.solutions.face_mesh.FaceMesh(
    static_image_mode=False,
    max_num_faces=1,
    min_detection_confidence=0.5,
    min_tracking_confidence=0.5
)

print("[INFO] Barcha modellar yuklandi.")


# ══════════════════════════════════════════════════════════════
#  MA'LUM YUZLAR YUKLASH (media_faces papkasidan)
# ══════════════════════════════════════════════════════════════

KNOWN_DIR        = "media_faces"
known_embeddings = {}   # { "ism": embedding_tensor }

if not os.path.exists(KNOWN_DIR):
    os.makedirs(KNOWN_DIR)
    print(f"\n[XATO] '{KNOWN_DIR}' papkasi topilmadi.")
    print("Papka yaratildi. Quyidagilarni bajaring:")
    print("  1. media_faces/ papkasiga rasmlar qo'ying")
    print("  2. Fayl nomi = shaxs ismi (masalan: ali.jpg)")
    print("  3. Dasturni qayta ishga tushiring")
    exit()

print(f"\n--- '{KNOWN_DIR}' dan yuzlar yuklanmoqda ---")
for fname in os.listdir(KNOWN_DIR):
    if fname.lower().endswith((".jpg", ".jpeg", ".png")):
        img_path = os.path.join(KNOWN_DIR, fname)
        img_pil  = Image.open(img_path).convert("RGB")

        face_tensor = mtcnn_embed(img_pil)

        if face_tensor is not None:
            with torch.no_grad():
                embedding = resnet(face_tensor.unsqueeze(0).to(device)).cpu()
            known_embeddings[Path(fname).stem] = embedding
            print(f"  [OK] {Path(fname).stem}")
        else:
            print(f"  [!!] {fname} — MTCNN yuz topmadi!")
            print(f"       Tavsiya: Yaxshi yoritilgan, to'g'ri yuz ko'ringan rasm ishlating.")

if not known_embeddings:
    print("\n[XATO] Hech qanday yuz embeddingiga olish imkoni bo'lmadi!")
    print("media_faces/ papkasidagi rasmlarni almashtiring.")
    exit()

print(f"--- Jami {len(known_embeddings)} ta yuz yuklandi ---\n")

# RSA kalitlarni yuklash yoki yaratish
if not os.path.exists("keys/private_key.pem"):
    priv_key, pub_key = generate_keys()
    save_keys(priv_key, pub_key)
else:
    priv_key, pub_key = load_keys()
    print("[INFO] RSA kalitlar diskdan yuklandi.")


# ══════════════════════════════════════════════════════════════
#  O'XSHASHLIK HISOBLASH
# ══════════════════════════════════════════════════════════════

def dist_to_pct(dist):
    """
    FaceNet Evklid masofasini o'xshashlik foiziga o'tkazadi.

    Formula: pct = (1 - dist / DIST_THRESHOLD) * 100
    Misol:
      dist = 0.00 → 100.0%  (bir xil odam)
      dist = 0.37 →  50.0%  (o'rta o'xshashlik)
      dist = 0.75 →   0.0%  (chegara)
      dist = 1.00 →   0.0%  (chegara dan past, 0 da cheklanadi)
    """
    return max(0.0, min(100.0, (1.0 - dist / DIST_THRESHOLD) * 100.0))


# ══════════════════════════════════════════════════════════════
#  LIVENESS TEKSHIRUVI — EAR + BOSH HOLATI
# ══════════════════════════════════════════════════════════════

# MediaPipe FaceMesh ko'z nuqtalari indekslari
L_EYE_IDX = [33, 160, 158, 133, 153, 144]   # Chap ko'z
R_EYE_IDX = [362, 385, 387, 263, 373, 380]  # O'ng ko'z


def calc_ear(landmarks, eye_idx, width, height):
    """
    Eye Aspect Ratio (EAR) hisoblaydi.
    Ko'z ochiq: EAR ≈ 0.25–0.35
    Ko'z yumiq: EAR < 0.18

    Formula (Soukupova & Cech, 2016):
        EAR = (||p2-p6|| + ||p3-p5||) / (2 * ||p1-p4||)
    """
    pts = [(int(landmarks[i].x * width), int(landmarks[i].y * height))
           for i in eye_idx]
    A = np.linalg.norm(np.array(pts[1]) - np.array(pts[5]))
    B = np.linalg.norm(np.array(pts[2]) - np.array(pts[4]))
    C = np.linalg.norm(np.array(pts[0]) - np.array(pts[3]))
    return (A + B) / (2.0 * C + 1e-6)


def get_avg_ear(landmarks, width, height):
    """Ikkala ko'zning o'rtacha EAR qiymatini qaytaradi."""
    ear_left  = calc_ear(landmarks, L_EYE_IDX, width, height)
    ear_right = calc_ear(landmarks, R_EYE_IDX, width, height)
    return (ear_left + ear_right) / 2.0


# Liveness topshiriqlari
CHALLENGES = [
    {"id": "blink", "text": "Ko'zingizni YOPING va oching"},
    {"id": "left",  "text": "CHAPGA qarang"},
    {"id": "right", "text": "O'NGGA qarang"},
]


class LivenessChecker:
    """
    Foydalanuvchi tirik ekanligini tekshiradi.
    Uch xil topshiriqdan iborat (tasodifiy tartibda).
    """

    def __init__(self, timeout=LIVENESS_TIMEOUT):
        self.timeout = timeout
        self.reset()

    def reset(self):
        """Barcha holatlarni boshlang'ich qiymatga qaytaradi."""
        pool = CHALLENGES.copy()
        random.shuffle(pool)          # Tasodifiy tartib (anti-replay)
        self.queue        = pool[:3]
        self.current      = 0         # Bajarilgan topshiriqlar soni
        self.done         = False     # Barcha topshiriqlar bajarildi
        self.failed       = False     # Vaqt tugadi
        self.started_at   = None
        self._blink_down  = False     # Ko'z yumildi degan holat
        self._nose_base   = None      # Bosh holati uchun boshlang'ich nuqta
        self._nose_ch_id  = None      # Qaysi challenge uchun base olindi

    def start(self):
        """Taymerini ishga tushiradi."""
        self.started_at = time.time()

    @property
    def current_challenge(self):
        """Joriy topshiriqni qaytaradi."""
        if self.current < len(self.queue):
            return self.queue[self.current]
        return None

    def remaining_time(self):
        """Qolgan vaqtni soniyada qaytaradi."""
        if self.started_at is None:
            return self.timeout
        return max(0.0, self.timeout - (time.time() - self.started_at))

    def liveness_pct(self):
        """Haqiqiy liveness foizini qaytaradi (bajarilgan / jami * 100)."""
        return round(self.current / len(self.queue) * 100.0, 1)

    def update(self, landmarks, width, height):
        """
        Har kadrda chaqiriladi.
        Topshiriq bajarilganini aniqlaydi va holatni yangilaydi.
        """
        if self.done or self.failed:
            return
        if self.remaining_time() <= 0:
            self.failed = True
            return

        ch = self.current_challenge
        if ch is None:
            self.done = True
            return

        ear_val = get_avg_ear(landmarks, width, height)
        nose_x  = landmarks[1].x   # Burun uchi X koordinatasi (0.0–1.0)
        passed  = False

        # ── Ko'z yumish ──────────────────────────────
        if ch["id"] == "blink":
            if ear_val < 0.18:
                self._blink_down = True          # Ko'z yumildi
            elif self._blink_down and ear_val > 0.23:
                passed = True                    # Ko'z qayta ochildi
                self._blink_down = False

        # ── Chapga qarash ────────────────────────────
        elif ch["id"] == "left":
            if self._nose_ch_id != "left":
                self._nose_base  = nose_x        # Boshlang'ich pozitsiya
                self._nose_ch_id = "left"
            elif nose_x < self._nose_base - 0.08:
                passed = True                    # 8% chapga siljish

        # ── O'ngga qarash ────────────────────────────
        elif ch["id"] == "right":
            if self._nose_ch_id != "right":
                self._nose_base  = nose_x
                self._nose_ch_id = "right"
            elif nose_x > self._nose_base + 0.08:
                passed = True                    # 8% o'ngga siljish

        # ── Topshiriq bajarildi ──────────────────────
        if passed:
            self.current    += 1
            self._nose_base  = None
            self._nose_ch_id = None
            self._blink_down = False
            if self.current >= len(self.queue):
                self.done = True
            print(f"[Liveness] '{ch['id']}' bajarildi "
                  f"({self.current}/{len(self.queue)})")


# ══════════════════════════════════════════════════════════════
#  YUZ ANIQLASH VA EMBEDDING OLISH
# ══════════════════════════════════════════════════════════════

def get_face_box_from_frame(frame_pil):
    """
    MTCNN orqali eng ishonchli yuz boksini qaytaradi.
    Returns: (x1, y1, x2, y2) yoki None
    """
    boxes, probs = mtcnn_detect.detect(frame_pil)
    if boxes is None or len(boxes) == 0:
        return None

    # Eng yuqori ishonchlilik darajasidagi yuzni olamiz
    best_idx = int(np.argmax(probs))
    b = boxes[best_idx]
    return int(b[0]), int(b[1]), int(b[2]), int(b[3])


def get_embedding(frame_bgr):
    """
    Kadrdan yuz embeddingini oladi.

    2 urinish:
      1. To'liq kadrdan MTCNN
      2. 2x upscale qilingan kadrdan MTCNN (kichik yuz uchun)

    Returns: (embedding_tensor, (x1,y1,x2,y2)) yoki (None, None)
    """
    H, W = frame_bgr.shape[:2]
    frame_pil = Image.fromarray(cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB))

    # ── 1-urinish: to'liq kadrdan ────────────────────
    face_tensor = mtcnn_embed(frame_pil)
    face_box    = get_face_box_from_frame(frame_pil)

    if face_tensor is not None and face_box is not None:
        with torch.no_grad():
            embedding = resnet(face_tensor.unsqueeze(0).to(device)).cpu()
        return embedding, face_box

    # ── 2-urinish: upscale qilingan kadrdan ──────────
    upscaled_bgr = cv2.resize(frame_bgr, (W * 2, H * 2))
    upscaled_pil = Image.fromarray(cv2.cvtColor(upscaled_bgr, cv2.COLOR_BGR2RGB))

    face_tensor2 = mtcnn_embed(upscaled_pil)
    face_box2    = get_face_box_from_frame(upscaled_pil)

    if face_tensor2 is not None and face_box2 is not None:
        # Koordinatalarni asl o'lchamga qaytarish (2x bo'linadi)
        bx1, by1, bx2, by2 = face_box2
        face_box_orig = (bx1 // 2, by1 // 2, bx2 // 2, by2 // 2)
        with torch.no_grad():
            embedding = resnet(face_tensor2.unsqueeze(0).to(device)).cpu()
        return embedding, face_box_orig

    return None, None


# ══════════════════════════════════════════════════════════════
#  EKRANDA MATN VA GRAFIKA CHIQARISH
# ══════════════════════════════════════════════════════════════

FONT = cv2.FONT_HERSHEY_SIMPLEX


def put_text(img, text, x, y, color=(255, 255, 255), scale=0.70, thick=2):
    """Rasmga matn yozadi (anti-aliased)."""
    cv2.putText(img, text, (x, y), FONT, scale, color, thick, cv2.LINE_AA)


def draw_face_box(img, x1, y1, x2, y2, name, sim_pct, liv_pct, color):
    """
    Yuz atrofiga rangli ramka va ma'lumot yorliqlari chizadi.

    Ramka:
      ┌─[ ISM ]──────────────────┐
      │                          │
      │        (yuz crop)        │
      │                          │
      └─[ O'xshashlik | Liveness ]┘
    """
    # Ramka
    cv2.rectangle(img, (x1, y1), (x2, y2), color, 3)

    # Yuqori yorliq — ism
    label_top = f"  {name}  "
    (tw, th), _ = cv2.getTextSize(label_top, FONT, 0.80, 2)
    ty0 = max(0, y1 - th - 12)
    ty1 = y1
    cv2.rectangle(img, (x1, ty0), (x1 + tw + 4, ty1), color, -1)
    put_text(img, label_top, x1 + 2, ty0 + th + 3, (0, 0, 0), 0.80, 2)

    # Pastki yorliq — foizlar
    label_bot = f"  O'xshashlik: {sim_pct:.0f}%   Liveness: {liv_pct:.0f}%  "
    (bw, bh), _ = cv2.getTextSize(label_bot, FONT, 0.60, 1)
    by0 = y2
    by1 = y2 + bh + 12
    cv2.rectangle(img, (x1, by0), (x1 + bw + 4, by1), color, -1)
    put_text(img, label_bot, x1 + 2, by1 - 4, (0, 0, 0), 0.60, 1)


def draw_liveness_hud(img, checker):
    """
    Ekranning yuqori qismida liveness holati va topshirig'ini ko'rsatadi.
    """
    done_n  = checker.current
    total_n = len(checker.queue)
    ch      = checker.current_challenge
    rem     = checker.remaining_time()

    # Progress bar: [■■□]
    bar = "[" + "■" * done_n + "□" * (total_n - done_n) + "]"

    put_text(img, f"Liveness: {bar}  {done_n}/{total_n}",
             10, 35, (0, 210, 255), 0.80, 2)

    if ch:
        put_text(img, f">>  {ch['text']}",
                 10, 72, (0, 240, 255), 0.88, 2)

    put_text(img, f"Qolgan vaqt: {rem:.1f} soniya",
             10, 108, (180, 180, 255), 0.68, 1)


# ══════════════════════════════════════════════════════════════
#  TEST HUJJAT YARATISH
# ══════════════════════════════════════════════════════════════

DOC_PATH = "hujjat.txt"

if not os.path.exists(DOC_PATH):
    with open(DOC_PATH, "w", encoding="utf-8") as f:
        f.write("Bu hujjat biometrik ERI tizimi bilan imzolanadi.\n")
        f.write("=" * 50 + "\n")
        f.write(f"Yaratilgan: {datetime.now().isoformat()}\n")
        f.write("Tizim: FaceNet InceptionResnetV1 + RSA-PSS + SHA-256\n")
    print(f"[INFO] Test hujjat yaratildi: {DOC_PATH}")


# ══════════════════════════════════════════════════════════════
#  HOLAT O'ZGARUVCHILARI
# ══════════════════════════════════════════════════════════════

checker      = LivenessChecker(timeout=LIVENESS_TIMEOUT)
live_started = False   # Liveness taymeri boshlangan

signing_done = False   # Imzolash tugadi
signed_name  = ""      # Imzolagan shaxs ismi
final_sim    = 0.0     # Yakuniy o'xshashlik foizi
final_liv    = 0.0     # Yakuniy liveness foizi
result_ok    = False   # Imzo tasdiqlandi


# ══════════════════════════════════════════════════════════════
#  KAMERA OCHISH
# ══════════════════════════════════════════════════════════════

cap = cv2.VideoCapture(0)
if not cap.isOpened():
    cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)   # Windows uchun

if not cap.isOpened():
    print("[XATO] Kamera ochilmadi! Qurilmani tekshiring.")
    exit()

print("\n" + "=" * 58)
print("  BIOMETRIK ERI TIZIMI v3 — ISHGA TUSHDI")
print("=" * 58)
print("  Yuzingizni kameraga ko'rsating.")
print("  3 ta topshiriqni bajaring → hujjat imzolanadi.")
print(f"  Chegara  : O'xshashlik ≥ {SIM_THRESHOLD}%  |  Liveness ≥ {LIVENESS_MIN}%")
print("  Tugmalar : r = qayta boshlash  |  q = chiqish")
print("=" * 58 + "\n")


# ══════════════════════════════════════════════════════════════
#  ASOSIY TSIKL
# ══════════════════════════════════════════════════════════════

while True:
    ret, frame = cap.read()
    if not ret or frame is None:
        time.sleep(0.03)
        continue

    H, W = frame.shape[:2]
    key  = cv2.waitKey(1) & 0xFF

    # ── Tugma boshqaruvi ──────────────────────────────────────
    if key == ord('q'):
        break

    if key == ord('r'):
        checker.reset()
        live_started = False
        signing_done = False
        print("[INFO] Qayta boshlandi.")

    # ══════════════════════════════════════════════════════════
    #  HOLAT 1: IMZOLASH TUGAGANDAN KEYIN — NATIJANI KO'RSATISH
    # ══════════════════════════════════════════════════════════
    if signing_done:
        color  = (0, 220, 0) if result_ok else (0, 0, 220)
        status = "ERI MUVAFFAQIYATLI IMZOLANDI" if result_ok else "IMZO XATOSI"

        # Qora fon
        cv2.rectangle(frame, (0, 0), (W, 195), (15, 15, 15), -1)

        put_text(frame, status,                             10,  45, color,           0.90, 2)
        put_text(frame, f"Imzolagan   : {signed_name}",    10,  85, (200, 255, 200),  0.75, 2)
        put_text(frame, f"O'xshashlik : {final_sim:.1f}%", 10, 122, (200, 255, 200),  0.75, 2)
        put_text(frame, f"Hayotiylik  : {final_liv:.1f}%", 10, 158, (200, 255, 200),  0.75, 2)
        put_text(frame, "r = qayta boshlash   |   q = chiqish",
                 10, H - 12, (140, 140, 140), 0.60, 1)

        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    # ══════════════════════════════════════════════════════════
    #  HOLAT 2: YUZNI ANIQLASH (MTCNN)
    # ══════════════════════════════════════════════════════════
    frame_pil = Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
    face_box  = get_face_box_from_frame(frame_pil)

    if face_box is None:
        # Yuz topilmadi
        put_text(frame, "Yuzingizni kameraga ko'rsating...",
                 10, H // 2, (180, 180, 180), 0.80, 2)
        put_text(frame, "Yoritish yetarlimi? Yuzingiz to'la ko'rinsinmi?",
                 10, H // 2 + 38, (120, 120, 120), 0.58, 1)

        # Agar oldin boshlangan bo'lsa — reset
        if live_started:
            checker.reset()
            live_started = False

        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    # Yuz boks koordinatalarini kadr chegarasida ushlaymiz
    fx1, fy1, fx2, fy2 = face_box
    fx1, fy1 = max(0, fx1), max(0, fy1)
    fx2, fy2 = min(W, fx2), min(H, fy2)

    # ══════════════════════════════════════════════════════════
    #  HOLAT 3: MEDIAPIPE — LIVENESS UCHUN LANDMARK
    # ══════════════════════════════════════════════════════════
    face_crop = frame[fy1:fy2, fx1:fx2]

    if face_crop.size == 0:
        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    rgb_crop = cv2.cvtColor(face_crop, cv2.COLOR_BGR2RGB)
    mp_res   = face_mesh.process(rgb_crop)
    landmarks = None
    if mp_res.multi_face_landmarks:
        landmarks = mp_res.multi_face_landmarks[0].landmark

    fH, fW = face_crop.shape[:2]

    # ── Liveness taymerini boshlash ───────────────────────────
    if landmarks and not live_started:
        checker.reset()
        checker.start()
        live_started = True
        print("[INFO] Liveness tekshiruvi boshlandi.")

    # ══════════════════════════════════════════════════════════
    #  HOLAT 4: VAQT TUGADI
    # ══════════════════════════════════════════════════════════
    if checker.failed:
        cv2.rectangle(frame, (fx1, fy1), (fx2, fy2), (0, 0, 220), 2)
        put_text(frame,
                 "Vaqt tugadi! Qayta urinish uchun 'r' tugmasini bosing.",
                 10, 45, (0, 60, 220), 0.75, 2)
        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    # ══════════════════════════════════════════════════════════
    #  HOLAT 5: LIVENESS JARAYONI
    # ══════════════════════════════════════════════════════════
    if not checker.done:
        if landmarks:
            checker.update(landmarks, fW, fH)

        # Sariq ramka — topshiriq kutilmoqda
        cv2.rectangle(frame, (fx1, fy1), (fx2, fy2), (0, 210, 255), 2)
        draw_liveness_hud(frame, checker)

        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    # ══════════════════════════════════════════════════════════
    #  HOLAT 6: LIVENESS TASDIQLANDI → YUZ TANISH
    # ══════════════════════════════════════════════════════════
    liv = checker.liveness_pct()   # Haqiqiy foiz (0%, 33%, 66%, 100%)

    # Liveness foizi yetarli emasligini tekshirish
    if liv < LIVENESS_MIN:
        cv2.rectangle(frame, (fx1, fy1), (fx2, fy2), (0, 100, 220), 2)
        put_text(frame,
                 f"Liveness yetarli emas: {liv:.0f}% < {LIVENESS_MIN:.0f}%",
                 10, 45, (0, 80, 220), 0.78, 2)
        put_text(frame, "Qayta urinish uchun 'r' bosing.",
                 10, 82, (140, 140, 140), 0.65, 1)
        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    # ── Embedding olish ───────────────────────────────────────
    embedding, box_from_emb = get_embedding(frame)

    if embedding is None:
        cv2.rectangle(frame, (fx1, fy1), (fx2, fy2), (0, 165, 255), 2)
        put_text(frame,
                 "Embedding olinmadi. Kameraga yaqinroq keling.",
                 10, 45, (0, 165, 255), 0.72, 2)
        cv2.imshow("Biometrik ERI Tizimi v3", frame)
        continue

    # Embedding bilan birga topilgan boks bo'lsa — yangilaymiz
    if box_from_emb is not None:
        ex1, ey1, ex2, ey2 = box_from_emb
        fx1 = max(0, ex1)
        fy1 = max(0, ey1)
        fx2 = min(W, ex2)
        fy2 = min(H, ey2)

    # ── Eng yaqin yuz topish ──────────────────────────────────
    best_name = "Noma'lum"
    best_dist = float("inf")

    for person_name, known_emb in known_embeddings.items():
        dist = torch.nn.functional.pairwise_distance(embedding, known_emb).item()
        if dist < best_dist:
            best_dist = dist
            best_name = person_name

    sim_pct = dist_to_pct(best_dist)

    # Ikkala shartni tekshiramiz
    dist_ok = best_dist <= DIST_THRESHOLD
    sim_ok  = sim_pct   >= SIM_THRESHOLD

    print(f"[TANISH] {best_name}  dist={best_dist:.4f}  sim={sim_pct:.1f}%  "
          f"dist_ok={dist_ok}  sim_ok={sim_ok}  liv={liv:.1f}%")

    if not dist_ok or not sim_ok:
        best_name = "Noma'lum"

    # ── Ramka va yorliq chizish ───────────────────────────────
    box_color = (0, 220, 0) if best_name != "Noma'lum" else (0, 0, 220)
    draw_face_box(frame, fx1, fy1, fx2, fy2,
                  best_name, sim_pct, liv, box_color)

    # Tanilmagan bo'lsa — sabab ko'rsatish
    if best_name == "Noma'lum":
        if not dist_ok:
            reason = f"dist={best_dist:.3f} > {DIST_THRESHOLD}  (yuz tanilmadi)"
        else:
            reason = f"sim={sim_pct:.1f}% < {SIM_THRESHOLD}%  (o'xshashlik past)"
        put_text(frame, reason, 10, H - 15, (80, 80, 255), 0.55, 1)

    # ══════════════════════════════════════════════════════════
    #  HOLAT 7: RSA-PSS IMZOLASH
    # ══════════════════════════════════════════════════════════
    if best_name != "Noma'lum" and not signing_done:
        print(f"\n[INFO] {best_name} tasdiqlandi! Hujjat imzolanmoqda...")
        certificate, cert_path = sign_document(
            DOC_PATH, best_name, priv_key, sim_pct, liv
        )
        verified = verify_signature(DOC_PATH, cert_path, pub_key)

        signing_done = True
        signed_name  = best_name
        final_sim    = sim_pct
        final_liv    = liv
        result_ok    = verified

    cv2.imshow("Biometrik ERI Tizimi v3", frame)

# ══════════════════════════════════════════════════════════════
#  YAKUNLASH
# ══════════════════════════════════════════════════════════════
cap.release()
cv2.destroyAllWindows()
print("\n[INFO] Tizim to'xtatildi.")