import cv2
import torch
import numpy as np
from pathlib import Path
from ultralytics import YOLO
from facenet_pytorch import InceptionResnetV1, MTCNN
from PIL import Image
import os
import mediapipe as mp

# ===== 1️⃣ MODEL VA DEVICE =====
device = 'cuda' if torch.cuda.is_available() else 'cpu'
print(f"[INFO] Qurilma: {device}")

yolo_model = YOLO("yolov8n.pt")  
resnet = InceptionResnetV1(pretrained='vggface2').eval().to(device)
mtcnn = MTCNN(image_size=160, margin=0, device=device)

mp_face_mesh = mp.solutions.face_mesh
face_mesh = mp_face_mesh.FaceMesh(static_image_mode=False, max_num_faces=1)

def eyes_ratio(landmarks, w, h):
    def ratio(pts_idx):
        pts = [(int(landmarks[i].x * w), int(landmarks[i].y * h)) for i in pts_idx]
        A = np.linalg.norm(np.array(pts[1]) - np.array(pts[5]))
        B = np.linalg.norm(np.array(pts[2]) - np.array(pts[4]))
        C = np.linalg.norm(np.array(pts[0]) - np.array(pts[3]))
        return (A + B) / (2.0 * C + 1e-6)
    left = [33, 160, 158, 133, 153, 144]
    right = [362, 385, 387, 263, 373, 380]
    return (ratio(left) + ratio(right)) / 2.0

# ===== 2️⃣ YUZ BAZASI =====
KNOWN_DIR = "media_faces"
EMBED_THRESHOLD = 0.55  # Distance threshold
known_embeddings = {}

if os.path.exists(KNOWN_DIR):
    print("[INFO] Yuzlar bazasi yuklanmoqda...")
    for file in os.listdir(KNOWN_DIR):
        if file.lower().endswith((".jpg", ".jpeg", ".png")):
            img = Image.open(os.path.join(KNOWN_DIR, file)).convert('RGB')
            face = mtcnn(img)
            if face is not None:
                emb = resnet(face.unsqueeze(0).to(device)).detach().cpu()
                known_embeddings[Path(file).stem] = emb
                print(f"✅ {Path(file).stem} yuklandi.")

# ===== 3️⃣ REAL-TIME TANISH =====
cap = cv2.VideoCapture(0)  # Lokal kamera
live_triggered = False 

while True:
    ret, frame = cap.read()
    if not ret: break

    results = yolo_model(frame, verbose=False, classes=[0])
    
    for r in results:
        for box in r.boxes.xyxy:
            x1, y1, x2, y2 = map(int, box[:4])
            face_crop = frame[y1:y2, x1:x2]
            if face_crop.size == 0: continue

            rgb_crop = cv2.cvtColor(face_crop, cv2.COLOR_BGR2RGB)
            
            # --- 1️⃣ Liveness (jonlilik) ---
            res_mp = face_mesh.process(rgb_crop)
            live_score = 0
            if res_mp.multi_face_landmarks:
                lm = res_mp.multi_face_landmarks[0].landmark
                e_ratio = eyes_ratio(lm, face_crop.shape[1], face_crop.shape[0])
                live_score = int(max(0, min(100, (0.30 - e_ratio) * 600)))
                if live_score >= 25:
                    live_triggered = True

            # --- 2️⃣ Similarity / Tanishlik ---
            best_name = "Unknown"
            min_dist = 100
            face_tensor = mtcnn(Image.fromarray(rgb_crop))
            
            if face_tensor is not None:
                current_emb = resnet(face_tensor.unsqueeze(0).to(device)).detach().cpu()
                for name, known_emb in known_embeddings.items():
                    dist = torch.dist(current_emb, known_emb).item()
                    if dist < min_dist:
                        min_dist = dist
                        best_name = name

                # Similarity foizini eksponent formula bilan
                similarity_pct = int(np.clip(np.exp(-min_dist * 3.0) * 100, 0, 100))
                
                # Thresholddan oshsa, Unknown qilib qo'yamiz
                if min_dist > EMBED_THRESHOLD:
                    best_name = "Unknown"

            else:
                similarity_pct = 0
                best_name = "Unknown"

            # --- 3️⃣ Vizualizatsiya ---
            if best_name == "Unknown" or similarity_pct < 60:
                status_color = (0, 0, 255)  # Qizil
                display_name = "Unknown"
                liveness_text = f"Liveness: {live_score}%"
            else:
                status_color = (0, 255, 0)  # Yashil
                display_name = best_name
                liveness_text = f"Liveness: {live_score}% {'[OK]' if live_triggered else '[SCAN]'}"

            # Ramka chizish
            cv2.rectangle(frame, (x1, y1), (x2, y2), status_color, 2)
            
            # Matn orqasiga fon
            cv2.rectangle(frame, (x1, y1 - 45), (x2, y1), status_color, -1)
            
            # Ism va foiz
            cv2.putText(frame, f"{display_name} ({similarity_pct}%)", (x1 + 5, y1 - 25), 
                        cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 255, 255), 2)
            cv2.putText(frame, liveness_text, (x1 + 5, y1 - 7), 
                        cv2.FONT_HERSHEY_SIMPLEX, 0.4, (255, 255, 255), 1)

    cv2.imshow("Smart Face AI System 2026", frame)
    
    key = cv2.waitKey(1) & 0xFF
    if key == ord('q'): break  # Chiqish
    if key == ord('r'): live_triggered = False  # Reset liveness

cap.release()
cv2.destroyAllWindows()
