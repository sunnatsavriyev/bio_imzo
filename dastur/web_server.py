import cv2
import torch
import numpy as np
from pathlib import Path
from facenet_pytorch import InceptionResnetV1, MTCNN
from PIL import Image
import mediapipe as mp
import os, random, time, hashlib, json, base64
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

from fastapi import FastAPI, File, UploadFile, Form, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# ══════════════════════════════════════════════════════════════
#  TIZIM SOZLAMALARI
# ══════════════════════════════════════════════════════════════

DIST_THRESHOLD = 0.65       # L2-normalizatsiya qilingan Evklid masofa chegarasi
SIM_THRESHOLD  = 70.0       # Kosinus o'xshashligi bo'yicha minimal chegara (%)
LIVENESS_MIN   = 66.0       # Minimal liveness topshiriqlar foizi
KEY_PASSPHRASE = b"ERI_kalit_2026"
LIVENESS_TIMEOUT = 20.0

# FastAPI Ilovasi
app = FastAPI(title="Biometrik ERI Web Tizimi", version="3.0")

# Static va Media_faces papkalarini mount qilish
os.makedirs("static", exist_ok=True)
os.makedirs("templates", exist_ok=True)
os.makedirs("media_faces", exist_ok=True)
os.makedirs("keys", exist_ok=True)

app.mount("/static/media_faces", StaticFiles(directory="media_faces"), name="media_faces")
app.mount("/static", StaticFiles(directory="static"), name="static")

# ══════════════════════════════════════════════════════════════
#  MODELLAR VA DIAGNOSTIKA
# ══════════════════════════════════════════════════════════════

device = 'cuda' if torch.cuda.is_available() else 'cpu'
print(f"[INFO] Backend Device: {device}")

# MTCNN yuz aniqlash modellari
mtcnn_detect = MTCNN(
    image_size=160, margin=20, keep_all=True,
    min_face_size=50, thresholds=[0.6, 0.7, 0.7], device=device
)

mtcnn_embed = MTCNN(
    image_size=160, margin=20, keep_all=False,
    min_face_size=50, thresholds=[0.6, 0.7, 0.7], device=device
)

# FaceNet embedding modeli
resnet = InceptionResnetV1(pretrained='vggface2').eval().to(device)

# MediaPipe FaceMesh
face_mesh = mp.solutions.face_mesh.FaceMesh(
    static_image_mode=False, max_num_faces=1,
    min_detection_confidence=0.5, min_tracking_confidence=0.5
)

# ═══════════════════════════════════════════════════════════
#  YUZLAR BAZASINI YUKLASH (L2 Normalizatsiya bilan)
# ═══════════════════════════════════════════════════════════

KNOWN_DIR = "media_faces"
known_embeddings = {}

def load_face_embeddings():
    """media_faces papkasidagi yuzlarni L2-normalizatsiya qilingan embedding ko'rinishida yuklaydi."""
    global known_embeddings
    known_embeddings = {}
    print("\n--- [BACKEND] Yuzlar bazasi L2 normalizatsiya bilan yuklanmoqda ---")
    
    for fname in os.listdir(KNOWN_DIR):
        if fname.lower().endswith((".jpg", ".jpeg", ".png")):
            img_path = os.path.join(KNOWN_DIR, fname)
            try:
                img_pil = Image.open(img_path).convert("RGB")
                face_tensor = mtcnn_embed(img_pil)
                
                if face_tensor is not None:
                    with torch.no_grad():
                        embedding = resnet(face_tensor.unsqueeze(0).to(device)).cpu()
                        # L2 Normalizatsiya
                        embedding = torch.nn.functional.normalize(embedding, p=2, dim=1)
                    known_embeddings[Path(fname).stem] = embedding
                    print(f"  [OK] {Path(fname).stem} yuklandi.")
                else:
                    print(f"  [!!] {fname} - Yuz aniqlanmadi!")
            except Exception as e:
                print(f"  [XATO] {fname} ni yuklashda xato: {e}")
                
    print(f"--- Jami {len(known_embeddings)} ta yuz yuklandi ---\n")

load_face_embeddings()

# ═══════════════════════════════════════════════════════════
#  RSA KALIT SAQLASH VA IMZOLASH LOGIKASI
# ═══════════════════════════════════════════════════════════

def get_keys():
    """RSA kalitlarni yuklaydi yoki yangi shifrlangan juftlik yaratadi."""
    priv_path = Path("keys/private_key.pem")
    pub_path = Path("keys/public_key.pem")
    
    if not priv_path.exists():
        print("[INFO] Yangi RSA kalitlar jufti yaratilmoqda...")
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048, backend=default_backend()
        )
        public_key = private_key.public_key()
        
        # Xususiy kalitni AES shifr bilan PEM formatda saqlash
        with open(priv_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(KEY_PASSPHRASE)
            ))
            
        # Ochiq kalitni PEM formatda saqlash
        with open(pub_path, "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
    else:
        # Yuklash
        with open(priv_path, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=KEY_PASSPHRASE, backend=default_backend()
            )
        with open(pub_path, "rb") as f:
            public_key = serialization.load_pem_public_key(
                f.read(), backend=default_backend()
            )
            
    return private_key, public_key

# ═══════════════════════════════════════════════════════════
#  LIVENESS CHEKCHILARI (EAR va Bosh burilishi)
# ═══════════════════════════════════════════════════════════

L_EYE_IDX = [33, 160, 158, 133, 153, 144]
R_EYE_IDX = [362, 385, 387, 263, 373, 380]

def calc_ear(landmarks, eye_idx, width, height):
    pts = [(int(landmarks[i].x * width), int(landmarks[i].y * height)) for i in eye_idx]
    A = np.linalg.norm(np.array(pts[1]) - np.array(pts[5]))
    B = np.linalg.norm(np.array(pts[2]) - np.array(pts[4]))
    C = np.linalg.norm(np.array(pts[0]) - np.array(pts[3]))
    return (A + B) / (2.0 * C + 1e-6)

def get_avg_ear(landmarks, width, height):
    return (calc_ear(landmarks, L_EYE_IDX, width, height) + calc_ear(landmarks, R_EYE_IDX, width, height)) / 2.0

CHALLENGES = [
    {"id": "blink", "text": "Ko'zingizni YOPING va oching"},
    {"id": "left",  "text": "Boshingizni CHAPGA buring"},
    {"id": "right", "text": "Boshingizni O'NGGA buring"},
]

class ActiveLivenessSession:
    def __init__(self):
        self.reset()
        
    def reset(self):
        pool = CHALLENGES.copy()
        random.shuffle(pool)
        self.queue = pool[:3]
        self.current = 0
        self.done = False
        self.failed = False
        self.started_at = None
        self._blink_down = False
        self._nose_base = None
        self._nose_ch_id = None
        
    def start(self):
        if self.started_at is None:
            self.started_at = time.time()
            
    def remaining_time(self):
        if self.started_at is None:
            return LIVENESS_TIMEOUT
        elapsed = time.time() - self.started_at
        return max(0.0, LIVENESS_TIMEOUT - elapsed)
        
    def liveness_pct(self):
        return round((self.current / len(self.queue)) * 100.0, 1)
        
    def update(self, landmarks, width, height):
        if self.done or self.failed:
            return
        if self.remaining_time() <= 0:
            self.failed = True
            return
            
        ch = self.queue[self.current] if self.current < len(self.queue) else None
        if ch is None:
            self.done = True
            return
            
        ear_val = get_avg_ear(landmarks, width, height)
        nose_x = landmarks[1].x
        passed = False
        
        if ch["id"] == "blink":
            if ear_val < 0.18:
                self._blink_down = True
            elif self._blink_down and ear_val > 0.23:
                passed = True
                self._blink_down = False
        elif ch["id"] == "left":
            if self._nose_ch_id != "left":
                self._nose_base = nose_x
                self._nose_ch_id = "left"
            elif nose_x < self._nose_base - 0.08:
                passed = True
        elif ch["id"] == "right":
            if self._nose_ch_id != "right":
                self._nose_base = nose_x
                self._nose_ch_id = "right"
            elif nose_x > self._nose_base + 0.08:
                passed = True
                
        if passed:
            self.current += 1
            self._nose_base = None
            self._nose_ch_id = None
            self._blink_down = False
            if self.current >= len(self.queue):
                self.done = True
                
# Global liveness sessiyasi (local prezentatsiya uchun bitta faol foydalanuvchi yetarli)
liveness_session = ActiveLivenessSession()

# ═══════════════════════════════════════════════════════════
#  YUZ ANIQLASH VA EMBEDDING SKANER
# ═══════════════════════════════════════════════════════════

def get_face_box_from_frame(frame_pil):
    boxes, probs = mtcnn_detect.detect(frame_pil)
    if boxes is None or len(boxes) == 0:
        return None
    best_idx = int(np.argmax(probs))
    b = boxes[best_idx]
    return int(b[0]), int(b[1]), int(b[2]), int(b[3])

def get_embedding_l2(frame_bgr):
    """
    MTCNN + FaceNet orqali L2 normalizatsiya qilingan embedding
    va yuz koordinatalarini 2-urinish bilan qaytaradi.
    """
    H, W = frame_bgr.shape[:2]
    frame_pil = Image.fromarray(cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB))
    
    # 1-urinish
    face_tensor = mtcnn_embed(frame_pil)
    face_box = get_face_box_from_frame(frame_pil)
    
    if face_tensor is not None and face_box is not None:
        with torch.no_grad():
            embedding = resnet(face_tensor.unsqueeze(0).to(device)).cpu()
            embedding = torch.nn.functional.normalize(embedding, p=2, dim=1)
        return embedding, face_box
        
    # 2-urinish (Upscale)
    upscaled_bgr = cv2.resize(frame_bgr, (W * 2, H * 2))
    upscaled_pil = Image.fromarray(cv2.cvtColor(upscaled_bgr, cv2.COLOR_BGR2RGB))
    
    face_tensor2 = mtcnn_embed(upscaled_pil)
    face_box2 = get_face_box_from_frame(upscaled_pil)
    
    if face_tensor2 is not None and face_box2 is not None:
        bx1, by1, bx2, by2 = face_box2
        face_box_orig = (bx1 // 2, by1 // 2, bx2 // 2, by2 // 2)
        with torch.no_grad():
            embedding = resnet(face_tensor2.unsqueeze(0).to(device)).cpu()
            embedding = torch.nn.functional.normalize(embedding, p=2, dim=1)
        return embedding, face_box_orig
        
    return None, None

def dist_to_pct(dist):
    """Euclidean L2 masofasini Kosinus o'xshashligi bo'yicha foizga o'tkazish."""
    cosine_sim = 1.0 - 0.5 * (dist ** 2)
    return max(0.0, min(100.0, cosine_sim * 100.0))

# ═══════════════════════════════════════════════════════════
#  HTTP INTERFEYS API LINIYALARI
# ═══════════════════════════════════════════════════════════

class FrameInput(BaseModel):
    image: str  # Base64 string

@app.get("/", response_class=HTMLResponse)
def serve_index():
    with open("templates/index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/api/system-info")
def get_system_info():
    return {"device": device}

@app.get("/api/users")
def get_users_list():
    users = []
    for fname in os.listdir(KNOWN_DIR):
        if fname.lower().endswith((".jpg", ".jpeg", ".png")):
            name = Path(fname).stem
            users.append({
                "name": name,
                "has_image": True
            })
    return users

@app.post("/api/reset-liveness")
def reset_liveness_api():
    liveness_session.reset()
    return {"status": "reset"}

@app.post("/api/process-frame")
def process_frame_api(data: FrameInput):
    """
    Brauzer veb-kamerasidan kelgan kadrni real-time qayta ishlaydi.
    Liveness, yuz tanish va masofani hisoblaydi.
    """
    try:
        # Base64 formatidagi rasmni OpenCV formatiga o'tkazish
        header, encoded = data.image.split(",", 1)
        img_data = base64.b64decode(encoded)
        nparr = np.frombuffer(img_data, np.uint8)
        frame = cv2.imdecode(nparr, cv2.IMREAD_COLOR) # 320x240 o'lchamda keladi
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Image decoding error: {e}")
        
    if frame is None:
        raise HTTPException(status_code=400, detail="Empty image frame.")
        
    H, W = frame.shape[:2]
    
    # 1. Yuz ramkasini olish (MTCNN)
    frame_pil = Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
    face_box = get_face_box_from_frame(frame_pil)
    
    # Agarda liveness timeout/failed bo'lgan bo'lsa
    if liveness_session.failed:
        return {
            "status": "failed",
            "face_detected": face_box is not None,
            "liveness_done": False,
            "liveness_pct": liveness_session.liveness_pct(),
            "remaining_time": 0.0,
            "matched_name": "Noma'lum",
            "similarity_pct": 0.0
        }
        
    if face_box is None:
        # Yuz topilmaganda, taymer boshlangan bo'lsa vaqt to'xtamaydi
        # liveness holati o'zgarmaydi
        return {
            "status": "active",
            "face_detected": False,
            "liveness_done": liveness_session.done,
            "liveness_pct": liveness_session.liveness_pct(),
            "remaining_time": liveness_session.remaining_time() if liveness_session.started_at else LIVENESS_TIMEOUT,
            "matched_name": "Noma'lum",
            "similarity_pct": 0.0
        }
        
    # Yuz boks koordinatalarini chegaralash
    fx1, fy1, fx2, fy2 = face_box
    fx1, fy1 = max(0, fx1), max(0, fy1)
    fx2, fy2 = min(W, fx2), min(H, fy2)
    
    face_crop = frame[fy1:fy2, fx1:fx2]
    
    # 2. MediaPipe FaceMesh Liveness Tekshiruvi
    liveness_done = liveness_session.done
    if face_crop.size > 0 and not liveness_done:
        rgb_crop = cv2.cvtColor(face_crop, cv2.COLOR_BGR2RGB)
        mp_res = face_mesh.process(rgb_crop)
        
        if mp_res.multi_face_landmarks:
            landmarks = mp_res.multi_face_landmarks[0].landmark
            # Taymerni faollashtirish
            liveness_session.start()
            # Liveness yangilash
            liveness_session.update(landmarks, face_crop.shape[1], face_crop.shape[0])
            liveness_done = liveness_session.done
            
    # 3. Yuzni Tanish va Kosinus O'xshashlik Foizi
    matched_name = "Noma'lum"
    similarity_pct = 0.0
    
    # Liveness muvaffaqiyatli o'tgandan so'nggina yuzni taniydi
    if liveness_done:
        embedding, _ = get_embedding_l2(frame)
        
        if embedding is not None:
            best_name = "Noma'lum"
            best_dist = float("inf")
            
            for person_name, known_emb in known_embeddings.items():
                dist = torch.nn.functional.pairwise_distance(embedding, known_emb).item()
                if dist < best_dist:
                    best_dist = dist
                    best_name = person_name
                    
            sim_pct = dist_to_pct(best_dist)
            
            if best_dist <= DIST_THRESHOLD and sim_pct >= SIM_THRESHOLD:
                matched_name = best_name
                similarity_pct = sim_pct
            else:
                similarity_pct = sim_pct
                
    # Natija qaytarish
    completed_challenges = [ch["id"] for ch in liveness_session.queue[:liveness_session.current]]
    current_ch = liveness_session.queue[liveness_session.current] if liveness_session.current < len(liveness_session.queue) else None
    
    return {
        "status": "active",
        "face_detected": True,
        "box": [fx1, fy1, fx2, fy2],
        "liveness_done": liveness_done,
        "liveness_pct": liveness_session.liveness_pct(),
        "remaining_time": liveness_session.remaining_time(),
        "challenges_completed": completed_challenges,
        "current_challenge": current_ch,
        "matched_name": matched_name,
        "similarity_pct": round(similarity_pct, 1)
    }

# ═══════════════════════════════════════════════════════════
#  HUJJAT IMZOLASH VA VERIFIKATSIYA API LINIYALARI
# ═══════════════════════════════════════════════════════════

@app.post("/api/sign-document")
async def sign_document_api(
    file: UploadFile = File(...),
    signer_name: str = Form(...),
    sim_pct: float = Form(...),
    liv_pct: float = Form(...)
):
    """Hujjatning xesh qiymatini olib RSA-PSS AES-kalit bilan imzolaydi."""
    try:
        # Faylni diskka yozish (Lokalda ishlashi uchun)
        doc_content = await file.read()
        doc_path = Path(file.filename)
        with open(doc_path, "wb") as f:
            f.write(doc_content)
            
        # Xesh hisoblash
        sha256 = hashlib.sha256()
        sha256.update(doc_content)
        doc_hash = sha256.hexdigest()
        
        # RSA Kalitlarni yuklash
        priv_key, _ = get_keys()
        
        # Kriptografik ERI Imzo Yaratish
        signed_at = datetime.now().isoformat()
        message = f"{doc_hash}:{signer_name}:{signed_at}".encode()
        
        signature_bytes = priv_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        # Sertifikat tuzish
        certificate = {
            "eri_version": "1.0",
            "huquqiy_asos": "OʻRQ-793 — ERI toʻgʻrisidagi qonun (2022)",
            "hujjat": {
                "yol": file.filename,
                "xesh_algoritm": "SHA-256",
                "xesh": doc_hash,
                "hajm_bayt": len(doc_content)
            },
            "imzolagan": {
                "ism": signer_name,
                "biometrik_usul": "Yuz tasviri (MTCNN + FaceNet InceptionResnetV1)",
                "oxshashlik_foizi": f"{sim_pct:.1f}%",
                "hayotiylik_foizi": f"{liv_pct:.1f}%",
                "liveness_usul": "MediaPipe FaceMesh — aktiv EAR + bosh holati"
            },
            "imzo": {
                "algoritm": "RSA-PSS + SHA-256",
                "kalit_uzunligi": "2048 bit",
                "qiymat": base64.b64encode(signature_bytes).decode()
            },
            "vaqt": {
                "imzolangan": signed_at,
                "vaqt_zonasi": "Asia/Tashkent (UTC+5)"
            }
        }
        
        # ERI faylni (.eri.json) diskka saqlash
        cert_path = doc_path.with_suffix(doc_path.suffix + ".eri.json")
        with open(cert_path, "w", encoding="utf-8") as f:
            json.dump(certificate, f, ensure_ascii=False, indent=2)
            
        return {
            "status": "success",
            "certificate": certificate,
            "cert_path": str(cert_path)
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.post("/api/verify-signature")
async def verify_signature_api(
    doc_file: UploadFile = File(...),
    sig_file: UploadFile = File(...)
):
    """Yuklangan asl hujjat va uning ERI (.eri.json) faylini RSA ochiq kalit orqali tekshiradi."""
    try:
        # Fayllarni o'qish
        doc_content = await doc_file.read()
        sig_content = await sig_file.read()
        
        cert = json.loads(sig_content.decode('utf-8'))
        
        # 1. SHA-256 Xesh tekshiruvi
        sha256 = hashlib.sha256()
        sha256.update(doc_content)
        current_hash = sha256.hexdigest()
        
        if current_hash != cert["hujjat"]["xesh"]:
            return {"status": "success", "verified": False, "reason": "hujjat_xesh_mos_emas"}
            
        # 2. RSA Kriptografik imzo tekshiruvi
        _, pub_key = get_keys()
        
        signature = base64.b64decode(cert["imzo"]["qiymat"])
        message = (
            f"{cert['hujjat']['xesh']}:"
            f"{cert['imzolagan']['ism']}:"
            f"{cert['vaqt']['imzolangan']}"
        ).encode()
        
        try:
            pub_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return {"status": "success", "verified": True}
        except Exception:
            return {"status": "success", "verified": False, "reason": "rsa_imzo_notogri"}
            
    except Exception as e:
        return {"status": "error", "message": str(e)}

# ═══════════════════════════════════════════════════════════
#  YANGI FOYDALANUVCHINI BAZAGA QO'SHISH API LINE
# ═══════════════════════════════════════════════════════════

class NewUserInput(BaseModel):
    name: str
    image: str # Base64 string

@app.post("/api/register-user")
def register_user_api(data: NewUserInput):
    """
    Yangi yuz tasvirini saqlaydi, uning embeddingini 
    generatsiya qiladi va xotiradagi bazaga L2 normalizatsiya bilan qo'shadi.
    """
    name = data.name.strip()
    if not name:
        return {"status": "error", "message": "Ism bo'sh bo'lishi mumkin emas"}
        
    try:
        header, encoded = data.image.split(",", 1)
        img_data = base64.b64decode(encoded)
        
        # media_faces/<name>.jpg fayliga yozish
        img_path = os.path.join(KNOWN_DIR, f"{name}.jpg")
        with open(img_path, "wb") as f:
            f.write(img_data)
            
        # Embedding olish
        img_pil = Image.open(img_path).convert("RGB")
        face_tensor = mtcnn_embed(img_pil)
        
        if face_tensor is not None:
            # Embeddingni L2 normalizatsiya bilan saqlash
            with torch.no_grad():
                embedding = resnet(face_tensor.unsqueeze(0).to(device)).cpu()
                embedding = torch.nn.functional.normalize(embedding, p=2, dim=1)
                
            global known_embeddings
            known_embeddings[name] = embedding
            print(f"[BACKEND] Yangi a'zo bazaga qo'shildi: {name} (L2 normalized)")
            return {"status": "success"}
        else:
            # Faylni o'chirish yuz aniqlanmasa
            if os.path.exists(img_path):
                os.remove(img_path)
            return {"status": "error", "message": "Rasmda yuz tasviri aniqlanmadi. Yaxshiroq rasm yuklang."}
            
    except Exception as e:
        return {"status": "error", "message": str(e)}

# ═══════════════════════════════════════════════════════════
#  FOYDALANUVCHINI O'CHIRISH API LINIYASI
# ═══════════════════════════════════════════════════════════

class DeleteUserInput(BaseModel):
    name: str

@app.post("/api/delete-user")
def delete_user_api(data: DeleteUserInput):
    """Foydalanuvchi tasvirini va embeddingini bazadan o'chiradi."""
    name = data.name.strip()
    if not name:
        return {"status": "error", "message": "Ism bo'sh bo'lishi mumkin emas"}
    try:
        # media_faces/<name>.jpg faylini o'chirish
        for fname in os.listdir(KNOWN_DIR):
            if Path(fname).stem == name:
                fpath = os.path.join(KNOWN_DIR, fname)
                if os.path.exists(fpath):
                    os.remove(fpath)
        
        # Xotiradan o'chirish
        global known_embeddings
        if name in known_embeddings:
            del known_embeddings[name]
            
        print(f"[BACKEND] Foydalanuvchi o'chirildi: {name}")
        return {"status": "success"}
    except Exception as e:
        return {"status": "error", "message": str(e)}
