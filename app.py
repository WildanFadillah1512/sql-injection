import streamlit as st
import pandas as pd
import numpy as np
import altair as alt
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC
from sklearn.metrics import confusion_matrix, accuracy_score

# --- KONFIGURASI HALAMAN (Wajib di baris pertama) ---
st.set_page_config(
    page_title="CyberGuard AI - SQL Injection Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- CSS CUSTOM UNTUK TAMPILAN MODERN ---
st.markdown("""
<style>
    .stApp {
        background-color: #0e1117;
        color: #fafafa;
    }
    .stTextArea textarea {
        background-color: #262730;
        color: #ffffff;
    }
    .highlight-red {
        background-color: #450a0a;
        padding: 5px;
        border-radius: 5px;
        color: #ff4b4b;
        font-weight: bold;
    }
    .highlight-green {
        background-color: #064e3b;
        padding: 5px;
        border-radius: 5px;
        color: #4ade80;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

# --- FUNGSI UTAMA (CACHE) ---
@st.cache_resource
def build_model():
    # 1. Dataset Diperluas
    pola_normal = [
        "SELECT * FROM users WHERE id = 1", "SELECT name FROM products WHERE category = 'shoes'",
        "INSERT INTO logs VALUES (10, '12:00')", "UPDATE users SET email = 'x' WHERE id = 5",
        "SELECT * FROM news WHERE id = 100", "DELETE FROM cart WHERE item_id = 50",
        "SELECT count(*) FROM orders", "SELECT description FROM items",
        "SELECT * FROM comments WHERE post_id = 55", "UPDATE profile SET bio = 'Hi' WHERE user = 'admin'"
    ]
    pola_serangan = [
        "SELECT * FROM users WHERE id = 1 OR 1=1", "SELECT * FROM users WHERE name = '' OR '1'='1'",
        "DROP TABLE users; --", "admin' --", "UNION SELECT 1, version(), user(), 4 --",
        "SELECT * FROM products WHERE id = 10; SHUTDOWN", "1' OR '1' = '1",
        "1; EXEC xp_cmdshell('dir')", "benchmark(10000000,MD5(1))", "'; WAITFOR DELAY '0:0:5'--"
    ]
    
    # Generate 2000 Data
    df = pd.DataFrame({
        'query': pola_normal * 100 + pola_serangan * 100,
        'label': [0] * 1000 + [1] * 1000
    })

    # 2. Training
    vectorizer = TfidfVectorizer(min_df=1, analyzer='word', token_pattern=r'\S+')
    X = vectorizer.fit_transform(df['query'])
    X_train, X_test, y_train, y_test = train_test_split(X, df['label'], test_size=0.2, random_state=42)
    
    model = SVC(kernel='linear', probability=True)
    model.fit(X_train, y_train)
    
    # 3. Metrics & Feature Importance
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred)
    
    # Ambil kata-kata paling berbahaya (Bobot tertinggi di SVM)
    feature_names = vectorizer.get_feature_names_out()
    coefs = model.coef_.toarray()[0]
    top_features = sorted(zip(coefs, feature_names), reverse=True)[:10] # Top 10 kata indikasi serangan
    
    return vectorizer, model, acc, cm, top_features

# Load Model
vectorizer, model, acc, cm, top_features = build_model()

# --- SIDEBAR ---
with st.sidebar:
    st.title("🛡️ CyberGuard AI")
    st.caption("v2.0 - Enhanced Edition")
    st.write("---")
    st.info(f"📊 **Akurasi Model:** {acc*100:.1f}%")
    st.write("---")
    st.markdown("**Panduan:**")
    st.markdown("1. Pilih tab 'Scanner'.")
    st.markdown("2. Pilih contoh atau ketik query.")
    st.markdown("3. AI akan menganalisa pola sintaks.")

# --- TABS UTAMA ---
tab1, tab2 = st.tabs(["🔍 Scanner Deteksi", "📈 Statistik & Kata Kunci"])

# === TAB 1: SCANNER ===
with tab1:
    st.header("Analisis Kerentanan SQL")
    st.write("Deteksi potensi serangan SQL Injection secara real-time.")

    # Pilihan Cepat (Quick Select)
    option = st.selectbox(
        "⚡ Pilih Contoh Cepat (Opsional):",
        (
            "Ketik Sendiri...",
            "Normal: Login User Standar",
            "Normal: Cari Produk",
            "Serangan: Login Bypass (OR 1=1)",
            "Serangan: Hapus Tabel (DROP)",
            "Serangan: Union Based Extraction"
        )
    )

    # Logika pengisi teks otomatis
    default_text = ""
    if option == "Normal: Login User Standar": default_text = "SELECT * FROM users WHERE id = 15"
    elif option == "Normal: Cari Produk": default_text = "SELECT name, price FROM products WHERE category = 'laptop'"
    elif option == "Serangan: Login Bypass (OR 1=1)": default_text = "SELECT * FROM users WHERE name = 'admin' OR 1=1"
    elif option == "Serangan: Hapus Tabel (DROP)": default_text = "DROP TABLE users; --"
    elif option == "Serangan: Union Based Extraction": default_text = "UNION SELECT 1, user(), database(), 4 --"

    # Input User
    user_input = st.text_area("SQL Query Input:", value=default_text, height=100, placeholder="Masukkan query database di sini...")

    col_btn, col_res = st.columns([1, 4])
    
    with col_btn:
        analyze = st.button("🚀 SCAN SEKARANG", type="primary", use_container_width=True)

    if analyze and user_input:
        # Proses Prediksi
        vec = vectorizer.transform([user_input])
        pred = model.predict(vec)[0]
        prob = model.predict_proba(vec)[0]
        
        st.write("---")
        with col_res:
            if pred == 1:
                # Layout Hasil Bahaya
                st.markdown(f"""
                <div class="highlight-red">
                    <h3>🚨 CRITICAL ALERT: SQL INJECTION DETECTED</h3>
                    <p>Confidence Level: <b>{prob[1]*100:.2f}%</b></p>
                </div>
                """, unsafe_allow_html=True)
                
                # Fitur Inovatif: Bedah Kata (Highlighting)
                st.subheader("🧐 Mengapa terdeteksi bahaya?")
                words = user_input.split()
                # Cari kata dalam input yang punya bobot tinggi di model
                feature_names = vectorizer.get_feature_names_out()
                coefs = model.coef_.toarray()[0]
                word_weights = {word: coef for word, coef in zip(feature_names, coefs)}
                
                suspicious_words = []
                for w in words:
                    clean_w = w.lower().strip("'").strip(";")
                    if clean_w in word_weights and word_weights[clean_w] > 0.5: # Ambang batas bobot
                         suspicious_words.append(f"`{w}`")
                
                if suspicious_words:
                    st.warning(f"Kata kunci mencurigakan ditemukan: {', '.join(suspicious_words)}")
                    st.markdown("Pola ini sering digunakan hacker untuk memanipulasi logika database.")
                else:
                    st.warning("Terdeteksi kombinasi pola struktur kalimat yang tidak wajar.")

            else:
                # Layout Hasil Aman
                st.markdown(f"""
                <div class="highlight-green">
                    <h3>✅ STATUS: SAFE QUERY</h3>
                    <p>Confidence Level: <b>{prob[0]*100:.2f}%</b></p>
                </div>
                """, unsafe_allow_html=True)
                st.success("Struktur query valid dan sesuai standar operasional database.")

# === TAB 2: INSIGHT MODEL ===
with tab2:
    st.header("🧠 Bagaimana AI Belajar?")
    
    c1, c2 = st.columns(2)
    
    with c1:
        st.subheader("Top 10 Kata 'Beracun'")
        st.caption("Kata-kata ini memiliki bobot tertinggi indikasi serangan:")
        
        # Buat Dataframe untuk Chart
        top_df = pd.DataFrame(top_features, columns=['Weight', 'Keyword'])
        
        # Chart Modern dengan Altair
        chart = alt.Chart(top_df).mark_bar().encode(
            x='Weight',
            y=alt.Y('Keyword', sort='-x'),
            color=alt.value('#ff4b4b'),
            tooltip=['Keyword', 'Weight']
        ).properties(height=300)
        
        st.altair_chart(chart, use_container_width=True)
        st.info("Semakin tinggi bobot (bar merah), semakin besar kemungkinan kata tersebut adalah bagian dari serangan.")

    with c2:
        st.subheader("Matriks Evaluasi")
        st.caption("Perbandingan prediksi vs kenyataan:")
        
        # Confusion Matrix Dataframe
        cm_data = pd.DataFrame(cm, index=['Aktual: Normal', 'Aktual: Serang'], 
                               columns=['Pred: Normal', 'Pred: Serang']).reset_index().melt(id_vars='index')
        
        # Heatmap Interactive
        heatmap = alt.Chart(cm_data).mark_rect().encode(
            x='variable:O',
            y='index:O',
            color='value:Q',
            tooltip=['index', 'variable', 'value']
        ).properties(width=300, height=300)
        
        text = heatmap.mark_text(baseline='middle').encode(
            text='value:Q',
            color=alt.value('white')
        )
        
        st.altair_chart(heatmap + text, use_container_width=True)