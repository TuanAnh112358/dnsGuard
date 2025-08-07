#!/usr/bin/env python3
"""
DGA Classifier Module
Phát hiện Domain Generation Algorithm (DGA) domains sử dụng Machine Learning
"""

import re
import math
import pickle
import numpy as np
from typing import List, Dict, Tuple, Optional
from collections import Counter
import os
import json
from datetime import datetime

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score, classification_report
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    print("Warning: scikit-learn not available. DGA detection will use rule-based approach only.")

class DGAFeatureExtractor:
    """Trích xuất features từ domain names để phân loại DGA"""
    
    def __init__(self):
        self.common_words = {
            'www', 'mail', 'ftp', 'admin', 'test', 'dev', 'api', 'cdn',
            'blog', 'news', 'shop', 'store', 'support', 'help', 'docs',
            'secure', 'login', 'account', 'service', 'web', 'app', 'mobile'
        }
        
        self.common_tlds = {
            '.com', '.org', '.net', '.edu', '.gov', '.mil', '.int',
            '.co', '.io', '.me', '.tv', '.info', '.biz'
        }
        
        self.suspicious_tlds = {
            '.tk', '.ml', '.ga', '.cf', '.click', '.download', '.work',
            '.party', '.bid', '.loan', '.cricket', '.science'
        }
    
    def extract_features(self, domain: str) -> Dict[str, float]:
        """Trích xuất features từ domain"""
        # Tách domain và TLD
        parts = domain.lower().split('.')
        if len(parts) < 2:
            return {}
        
        main_domain = parts[0]
        tld = '.' + '.'.join(parts[1:])
        
        features = {}
        
        # 1. Length features
        features['domain_length'] = len(main_domain)
        features['total_length'] = len(domain)
        features['subdomain_count'] = len(parts) - 2
        
        # 2. Character distribution
        features['digit_ratio'] = sum(c.isdigit() for c in main_domain) / len(main_domain) if main_domain else 0
        features['alpha_ratio'] = sum(c.isalpha() for c in main_domain) / len(main_domain) if main_domain else 0
        features['special_char_ratio'] = sum(not c.isalnum() for c in main_domain) / len(main_domain) if main_domain else 0
        
        # 3. Entropy
        features['entropy'] = self._calculate_entropy(main_domain)
        
        # 4. N-gram features
        features.update(self._get_ngram_features(main_domain))
        
        # 5. Dictionary features
        features['contains_common_word'] = float(any(word in main_domain for word in self.common_words))
        features['is_suspicious_tld'] = float(tld in self.suspicious_tlds)
        features['is_common_tld'] = float(tld in self.common_tlds)
        
        # 6. Pattern features
        features['consecutive_consonants'] = self._max_consecutive_consonants(main_domain)
        features['vowel_consonant_ratio'] = self._vowel_consonant_ratio(main_domain)
        features['repeated_chars'] = self._repeated_char_ratio(main_domain)
        
        # 7. Linguistic features
        features['pronounceable_score'] = self._pronounceable_score(main_domain)
        features['dictionary_distance'] = self._min_dictionary_distance(main_domain)
        
        return features
    
    def _calculate_entropy(self, string: str) -> float:
        """Tính entropy của string"""
        if not string:
            return 0
        
        counter = Counter(string.lower())
        length = len(string)
        entropy = 0
        
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _get_ngram_features(self, domain: str, n: int = 2) -> Dict[str, float]:
        """Trích xuất n-gram features"""
        if len(domain) < n:
            return {f'ngram_{n}_count': 0, f'ngram_{n}_entropy': 0}
        
        ngrams = [domain[i:i+n] for i in range(len(domain) - n + 1)]
        ngram_counts = Counter(ngrams)
        
        # Tính entropy của n-grams
        total_ngrams = len(ngrams)
        ngram_entropy = 0
        for count in ngram_counts.values():
            prob = count / total_ngrams
            ngram_entropy -= prob * math.log2(prob)
        
        return {
            f'ngram_{n}_count': len(ngram_counts),
            f'ngram_{n}_entropy': ngram_entropy,
            f'ngram_{n}_max_freq': max(ngram_counts.values()) / total_ngrams if ngram_counts else 0
        }
    
    def _max_consecutive_consonants(self, string: str) -> int:
        """Đếm số consonants liên tiếp tối đa"""
        vowels = set('aeiou')
        max_consonants = 0
        current_consonants = 0
        
        for char in string.lower():
            if char.isalpha():
                if char not in vowels:
                    current_consonants += 1
                    max_consonants = max(max_consonants, current_consonants)
                else:
                    current_consonants = 0
        
        return max_consonants
    
    def _vowel_consonant_ratio(self, string: str) -> float:
        """Tính tỷ lệ vowel/consonant"""
        vowels = set('aeiou')
        vowel_count = sum(1 for c in string.lower() if c in vowels)
        consonant_count = sum(1 for c in string.lower() if c.isalpha() and c not in vowels)
        
        if consonant_count == 0:
            return float('inf') if vowel_count > 0 else 0
        
        return vowel_count / consonant_count
    
    def _repeated_char_ratio(self, string: str) -> float:
        """Tính tỷ lệ ký tự lặp lại"""
        if len(string) <= 1:
            return 0
        
        repeated = 0
        for i in range(len(string) - 1):
            if string[i] == string[i + 1]:
                repeated += 1
        
        return repeated / (len(string) - 1)
    
    def _pronounceable_score(self, string: str) -> float:
        """Đánh giá khả năng phát âm của domain"""
        vowels = set('aeiou')
        score = 0
        
        for i, char in enumerate(string.lower()):
            if char.isalpha():
                # Bonus cho vowel sau consonant
                if char in vowels and i > 0 and string[i-1].lower() not in vowels:
                    score += 1
                # Penalty cho quá nhiều consonants liên tiếp
                elif char not in vowels:
                    consonant_streak = 1
                    j = i - 1
                    while j >= 0 and string[j].lower() not in vowels and string[j].isalpha():
                        consonant_streak += 1
                        j -= 1
                    if consonant_streak > 3:
                        score -= consonant_streak - 3
        
        return score / len(string) if string else 0
    
    def _min_dictionary_distance(self, domain: str) -> int:
        """Tính khoảng cách tối thiểu đến từ trong dictionary"""
        # Simplified dictionary - trong thực tế nên dùng dictionary đầy đủ
        common_domains = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple',
            'github', 'stackoverflow', 'wikipedia', 'youtube', 'twitter'
        ]
        
        if not domain:
            return 100
        
        min_distance = float('inf')
        for word in common_domains:
            distance = self._levenshtein_distance(domain, word)
            min_distance = min(min_distance, distance)
        
        return min_distance
    
    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """Tính khoảng cách Levenshtein"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        
        if len(s2) == 0:
            return len(s1)
        
        previous_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]

class DGAClassifier:
    """Classifier để phát hiện DGA domains"""
    
    def __init__(self, config: Dict):
        self.config = config
        self.feature_extractor = DGAFeatureExtractor()
        self.model = None
        self.vectorizer = None
        self.is_trained = False
        
        self.model_path = config.get('dga_model_path', 'data/dga_model.pkl')
        self.vectorizer_path = config.get('dga_vectorizer_path', 'data/dga_vectorizer.pkl')
        
        # Rule-based thresholds
        self.entropy_threshold = 3.5
        self.length_threshold = 12
        self.consonant_threshold = 4
        
        # Load pre-trained model if exists
        self._load_model()
    
    def _load_model(self):
        """Tải model đã được train"""
        try:
            if os.path.exists(self.model_path) and os.path.exists(self.vectorizer_path):
                with open(self.model_path, 'rb') as f:
                    self.model = pickle.load(f)
                with open(self.vectorizer_path, 'rb') as f:
                    self.vectorizer = pickle.load(f)
                self.is_trained = True
                print("Đã tải DGA model từ file")
        except Exception as e:
            print(f"Lỗi tải DGA model: {e}")
    
    def _save_model(self):
        """Lưu model đã train"""
        try:
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            with open(self.model_path, 'wb') as f:
                pickle.dump(self.model, f)
            with open(self.vectorizer_path, 'wb') as f:
                pickle.dump(self.vectorizer, f)
            print("Đã lưu DGA model")
        except Exception as e:
            print(f"Lỗi lưu DGA model: {e}")
    
    def train_model(self, legitimate_domains: List[str], dga_domains: List[str]):
        """Train model với dữ liệu legitimate và DGA domains"""
        if not SKLEARN_AVAILABLE:
            print("scikit-learn không có sẵn. Chỉ sử dụng rule-based detection.")
            return
        
        print(f"Training DGA model với {len(legitimate_domains)} legitimate và {len(dga_domains)} DGA domains...")
        
        # Chuẩn bị dữ liệu
        all_domains = legitimate_domains + dga_domains
        labels = [0] * len(legitimate_domains) + [1] * len(dga_domains)  # 0: legitimate, 1: DGA
        
        # Trích xuất features
        features_list = []
        char_features = []
        
        for domain in all_domains:
            # Numerical features
            features = self.feature_extractor.extract_features(domain)
            features_list.append(list(features.values()))
            
            # Character-level features for TF-IDF
            char_features.append(domain.lower())
        
        # Chuyển đổi thành numpy arrays
        X_numerical = np.array(features_list)
        
        # TF-IDF vectorization for character n-grams
        self.vectorizer = TfidfVectorizer(
            analyzer='char',
            ngram_range=(2, 4),
            max_features=1000,
            lowercase=True
        )
        X_tfidf = self.vectorizer.fit_transform(char_features).toarray()
        
        # Kết hợp features
        X = np.hstack([X_numerical, X_tfidf])
        y = np.array(labels)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        
        # Train model
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42,
            class_weight='balanced'
        )
        
        self.model.fit(X_train, y_train)
        
        # Evaluate
        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        print(f"Model accuracy: {accuracy:.3f}")
        print("Classification report:")
        print(classification_report(y_test, y_pred, target_names=['Legitimate', 'DGA']))
        
        self.is_trained = True
        self._save_model()
    
    def predict(self, domains: List[str]) -> List[Dict]:
        """Dự đoán domains có phải DGA không"""
        results = []
        
        for domain in domains:
            result = {
                'domain': domain,
                'is_dga': False,
                'confidence': 0.0,
                'method': 'rule_based',
                'features': {},
                'reasons': []
            }
            
            # Rule-based detection (luôn chạy)
            rule_result = self._rule_based_detection(domain)
            result.update(rule_result)
            
            # ML-based detection (nếu có model)
            if self.is_trained and SKLEARN_AVAILABLE:
                ml_result = self._ml_based_detection(domain)
                
                # Kết hợp kết quả
                if ml_result['confidence'] > 0.7:
                    result['is_dga'] = ml_result['is_dga']
                    result['confidence'] = ml_result['confidence']
                    result['method'] = 'ml_based'
                elif rule_result['confidence'] > 0.6:
                    result['method'] = 'rule_based'
                else:
                    # Trung bình weighted
                    combined_confidence = (rule_result['confidence'] * 0.3 + 
                                         ml_result['confidence'] * 0.7)
                    result['confidence'] = combined_confidence
                    result['is_dga'] = combined_confidence > 0.5
                    result['method'] = 'combined'
            
            results.append(result)
        
        return results
    
    def _rule_based_detection(self, domain: str) -> Dict:
        """Phát hiện DGA dựa trên rules"""
        features = self.feature_extractor.extract_features(domain)
        reasons = []
        score = 0
        
        # Rule 1: High entropy
        if features.get('entropy', 0) > self.entropy_threshold:
            score += 0.3
            reasons.append(f"High entropy: {features['entropy']:.2f}")
        
        # Rule 2: Long domain
        if features.get('domain_length', 0) > self.length_threshold:
            score += 0.2
            reasons.append(f"Long domain: {features['domain_length']} chars")
        
        # Rule 3: Too many consecutive consonants
        if features.get('consecutive_consonants', 0) > self.consonant_threshold:
            score += 0.2
            reasons.append(f"Many consecutive consonants: {features['consecutive_consonants']}")
        
        # Rule 4: Low pronounceable score
        if features.get('pronounceable_score', 0) < -0.1:
            score += 0.15
            reasons.append(f"Low pronounceable score: {features['pronounceable_score']:.2f}")
        
        # Rule 5: Suspicious TLD
        if features.get('is_suspicious_tld', 0) > 0:
            score += 0.25
            reasons.append("Suspicious TLD")
        
        # Rule 6: No common words
        if features.get('contains_common_word', 0) == 0 and features.get('domain_length', 0) > 8:
            score += 0.1
            reasons.append("No common words")
        
        # Rule 7: High digit ratio
        if features.get('digit_ratio', 0) > 0.3:
            score += 0.15
            reasons.append(f"High digit ratio: {features['digit_ratio']:.2f}")
        
        return {
            'is_dga': score > 0.5,
            'confidence': min(score, 1.0),
            'features': features,
            'reasons': reasons
        }
    
    def _ml_based_detection(self, domain: str) -> Dict:
        """Phát hiện DGA bằng ML model"""
        if not self.is_trained or not SKLEARN_AVAILABLE:
            return {'is_dga': False, 'confidence': 0.0}
        
        try:
            # Trích xuất features
            features = self.feature_extractor.extract_features(domain)
            X_numerical = np.array([list(features.values())])
            
            # TF-IDF features
            X_tfidf = self.vectorizer.transform([domain.lower()]).toarray()
            
            # Kết hợp features
            X = np.hstack([X_numerical, X_tfidf])
            
            # Dự đoán
            prediction = self.model.predict(X)[0]
            probability = self.model.predict_proba(X)[0]
            
            return {
                'is_dga': bool(prediction),
                'confidence': float(max(probability))
            }
        
        except Exception as e:
            print(f"Lỗi ML prediction: {e}")
            return {'is_dga': False, 'confidence': 0.0}
    
    def analyze_batch(self, domains: List[str], threshold: float = 0.5) -> Dict:
        """Phân tích batch domains"""
        results = self.predict(domains)
        
        dga_domains = [r for r in results if r['is_dga'] and r['confidence'] >= threshold]
        legitimate_domains = [r for r in results if not r['is_dga'] or r['confidence'] < threshold]
        
        analysis = {
            'total_domains': len(domains),
            'dga_count': len(dga_domains),
            'legitimate_count': len(legitimate_domains),
            'dga_percentage': len(dga_domains) / len(domains) * 100 if domains else 0,
            'dga_domains': dga_domains,
            'legitimate_domains': legitimate_domains,
            'analysis_time': datetime.now().isoformat(),
            'threshold_used': threshold
        }
        
        return analysis
    
    def get_dga_families(self, domains: List[str]) -> Dict[str, List[str]]:
        """Nhóm DGA domains theo family (dựa trên pattern tương tự)"""
        results = self.predict(domains)
        dga_results = [r for r in results if r['is_dga']]
        
        families = {}
        
        for result in dga_results:
            domain = result['domain']
            features = result['features']
            
            # Tạo signature cho domain
            signature = (
                round(features.get('entropy', 0), 1),
                features.get('domain_length', 0) // 5 * 5,  # Group by 5-char ranges
                features.get('consecutive_consonants', 0),
                int(features.get('is_suspicious_tld', 0))
            )
            
            family_name = f"DGA_Family_{hash(signature) % 1000:03d}"
            
            if family_name not in families:
                families[family_name] = {
                    'domains': [],
                    'signature': signature,
                    'count': 0
                }
            
            families[family_name]['domains'].append(domain)
            families[family_name]['count'] += 1
        
        return families

# Test và training data generator
def generate_sample_data():
    """Tạo sample data để test"""
    # Legitimate domains
    legitimate = [
        'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
        'github.com', 'stackoverflow.com', 'wikipedia.org', 'youtube.com',
        'twitter.com', 'linkedin.com', 'reddit.com', 'instagram.com',
        'apple.com', 'netflix.com', 'spotify.com', 'dropbox.com'
    ]
    
    # Simulated DGA domains
    dga = [
        'xkjdhfkjsdf.com', 'qwerty123abc.tk', 'randomstring456.ml',
        'abcdef987654.ga', 'ksdjfhksjdhf.cf', 'mnbvcxzasdfgh.click',
        'qazwsxedcrfv.work', 'plokijuhygtfr.party', 'zmxncbvalskdjf.bid'
    ]
    
    return legitimate, dga

# Test function
if __name__ == "__main__":
    config = {
        'dga_model_path': 'data/dga_model.pkl',
        'dga_vectorizer_path': 'data/dga_vectorizer.pkl'
    }
    
    classifier = DGAClassifier(config)
    
    # Test với sample data
    legitimate, dga = generate_sample_data()
    
    # Train model nếu có sklearn
    if SKLEARN_AVAILABLE:
        classifier.train_model(legitimate, dga)
    
    # Test prediction
    test_domains = [
        'google.com',
        'xkjdhfkjsdf.com',
        'github.com',
        'randomstring456.tk'
    ]
    
    results = classifier.predict(test_domains)
    
    print("DGA Classification Results:")
    for result in results:
        print(f"Domain: {result['domain']}")
        print(f"  Is DGA: {result['is_dga']}")
        print(f"  Confidence: {result['confidence']:.3f}")
        print(f"  Method: {result['method']}")
        if result['reasons']:
            print(f"  Reasons: {', '.join(result['reasons'])}")
        print()
    
    # Batch analysis
    analysis = classifier.analyze_batch(test_domains + legitimate + dga)
    print(f"Batch Analysis:")
    print(f"  Total: {analysis['total_domains']}")
    print(f"  DGA: {analysis['dga_count']} ({analysis['dga_percentage']:.1f}%)")
    print(f"  Legitimate: {analysis['legitimate_count']}")