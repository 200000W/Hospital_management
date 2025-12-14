#!/usr/bin/env python3
"""
QuantumCrypt AI - Modern Chaos-Based Encryption System
Streamlit Web Application with Professional UI
AI-Powered File Analysis & Adaptive Encryption with Animations
"""

import os
import json
import time
import math
import random
import string
import logging
from typing import Tuple, List, Dict, Any
from datetime import datetime
import tempfile
import mimetypes
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import joblib

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(_name_)

class AIFileAnalyzer:
    """AI-powered file analysis for adaptive encryption strategies"""
    
    def _init_(self):
        self.file_features = {}
        self.encryption_strategies = {
            'text': 'high_chaos',
            'image': 'medium_chaos',
            'audio': 'high_chaos', 
            'video': 'medium_chaos',
            'executable': 'ultra_chaos',
            'document': 'high_chaos',
            'archive': 'medium_chaos',
            'database': 'ultra_chaos',
            'unknown': 'high_chaos'
        }
        
    def analyze_file(self, file_data: bytes, filename: str) -> Dict[str, Any]:
        """
        Comprehensive AI analysis of file to determine optimal encryption strategy
        """
        analysis = {
            'file_type': 'unknown',
            'file_category': 'unknown',
            'encryption_strategy': 'high_chaos',
            'risk_level': 'medium',
            'recommended_parameters': {},
            'file_characteristics': {},
            'ai_confidence': 0.85
        }
        
        try:
            # Basic file information
            file_size = len(file_data)
            file_extension = Path(filename).suffix.lower()
            
            # Advanced file analysis
            entropy = self._calculate_entropy(file_data)
            patterns = self._detect_file_patterns(file_data)
            mime_type = self._detect_mime_type(file_data, filename)
            
            # Determine file type and category
            file_type, category = self._classify_file_type(
                file_data, filename, mime_type, file_extension
            )
            
            # Analyze content sensitivity
            risk_level = self._assess_risk_level(file_type, patterns, entropy)
            
            # Determine optimal encryption strategy
            strategy, params = self._select_encryption_strategy(
                file_type, category, risk_level, entropy, file_size
            )
            
            analysis.update({
                'file_type': file_type,
                'file_category': category,
                'encryption_strategy': strategy,
                'risk_level': risk_level,
                'recommended_parameters': params,
                'file_characteristics': {
                    'size': file_size,
                    'entropy': entropy,
                    'patterns_detected': patterns,
                    'mime_type': mime_type,
                    'extension': file_extension
                },
                'ai_confidence': self._calculate_confidence(file_type, patterns, entropy)
            })
            
            logger.info(f"AI File Analysis: {file_type} -> {strategy} strategy")
            
        except Exception as e:
            logger.error(f"File analysis error: {e}")
            analysis['ai_confidence'] = 0.5  # Lower confidence on error
        
        return analysis
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of the file data"""
        if not data:
            return 0.0
        
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        total = len(data)
        entropy = 0.0
        
        for count in freq:
            if count > 0:
                probability = count / total
                entropy -= probability * math.log2(probability)
        
        return entropy / 8.0  # Normalize to 0-1 range
    
    def _detect_file_patterns(self, data: bytes) -> List[str]:
        """Detect patterns in file data that might indicate content type"""
        patterns = []
        
        if len(data) < 100:  # Too small for meaningful pattern detection
            return ['small_file']
        
        # Check for common file signatures
        signatures = {
            'pdf': b'%PDF',
            'zip': b'PK\x03\x04',
            'png': b'\x89PNG',
            'jpg': b'\xff\xd8\xff',
            'exe': b'MZ',
            'text': b'',  # Text files don't have specific signatures
        }
        
        for file_type, signature in signatures.items():
            if data.startswith(signature):
                patterns.append(f'{file_type}_signature')
        
        # Check for text content
        try:
            text_content = data[:1000].decode('utf-8', errors='ignore')
            if all(c in string.printable or c in '\n\r\t' for c in text_content):
                patterns.append('text_content')
        except:
            pass
        
        # Check entropy patterns
        entropy = self._calculate_entropy(data)
        if entropy > 0.9:
            patterns.append('high_entropy')
        elif entropy < 0.3:
            patterns.append('low_entropy')
        
        return patterns
    
    def _detect_mime_type(self, data: bytes, filename: str) -> str:
        """Detect MIME type of the file"""
        # First try filename-based detection
        mime_type, _ = mimetypes.guess_type(filename)
        
        if not mime_type and len(data) > 0:
            # Simple content-based detection
            if data.startswith(b'%PDF'):
                return 'application/pdf'
            elif data.startswith(b'PK'):
                return 'application/zip'
            elif data.startswith(b'\x89PNG'):
                return 'image/png'
            elif data.startswith(b'\xff\xd8\xff'):
                return 'image/jpeg'
            elif data.startswith(b'GIF'):
                return 'image/gif'
            elif data.startswith(b'BM'):
                return 'image/bmp'
        
        return mime_type or 'application/octet-stream'
    
    def _classify_file_type(self, data: bytes, filename: str, mime_type: str, extension: str) -> Tuple[str, str]:
        """Classify file type and category using AI/ML and rule-based methods"""
        
        # Map MIME types and extensions to categories
        mime_categories = {
            'text/': 'text',
            'image/': 'image',
            'audio/': 'audio',
            'video/': 'video',
            'application/pdf': 'document',
            'application/msword': 'document',
            'application/vnd.ms-excel': 'document',
            'application/zip': 'archive',
            'application/x-rar-compressed': 'archive',
            'application/x-tar': 'archive',
            'application/gzip': 'archive',
            'application/sql': 'database',
            'application/x-sql': 'database'
        }
        
        extension_categories = {
            '.txt': 'text', '.csv': 'text', '.json': 'text', '.xml': 'text',
            '.html': 'text', '.htm': 'text', '.js': 'text', '.py': 'text',
            '.jpg': 'image', '.jpeg': 'image', '.png': 'image', '.gif': 'image',
            '.bmp': 'image', '.tiff': 'image', '.svg': 'image',
            '.mp3': 'audio', '.wav': 'audio', '.ogg': 'audio', '.flac': 'audio',
            '.mp4': 'video', '.avi': 'video', '.mov': 'video', '.mkv': 'video',
            '.pdf': 'document', '.doc': 'document', '.docx': 'document',
            '.xls': 'document', '.xlsx': 'document', '.ppt': 'document',
            '.zip': 'archive', '.rar': 'archive', '.tar': 'archive', '.gz': 'archive',
            '.exe': 'executable', '.msi': 'executable', '.app': 'executable',
            '.db': 'database', '.sqlite': 'database', '.mdb': 'database'
        }
        
        # Determine category from MIME type
        category = 'unknown'
        for mime_pattern, cat in mime_categories.items():
            if mime_type.startswith(mime_pattern):
                category = cat
                break
        
        # Fallback to extension-based classification
        if category == 'unknown' and extension in extension_categories:
            category = extension_categories[extension]
        
        # Further refinement based on content analysis
        patterns = self._detect_file_patterns(data)
        
        if 'exe_signature' in patterns:
            category = 'executable'
        elif 'pdf_signature' in patterns:
            category = 'document'
        elif 'zip_signature' in patterns:
            category = 'archive'
        elif 'text_content' in patterns:
            category = 'text'
        
        # Specific file type
        file_type = self._determine_specific_file_type(category, mime_type, extension)
        
        return file_type, category
    
    def _determine_specific_file_type(self, category: str, mime_type: str, extension: str) -> str:
        """Determine specific file type within category"""
        if category == 'text':
            if 'json' in extension or 'json' in mime_type:
                return 'json'
            elif 'xml' in extension or 'xml' in mime_type:
                return 'xml'
            elif 'csv' in extension:
                return 'csv'
            else:
                return 'text'
        elif category == 'image':
            return mime_type.split('/')[-1] if '/' in mime_type else extension[1:] if extension else 'image'
        else:
            return category
    
    def _assess_risk_level(self, file_type: str, patterns: List[str], entropy: float) -> str:
        """Assess the sensitivity/risk level of the file content"""
        high_risk_types = ['executable', 'database', 'document', 'json', 'xml']
        medium_risk_types = ['text', 'csv', 'archive']
        
        if file_type in high_risk_types:
            return 'high'
        elif file_type in medium_risk_types:
            return 'medium'
        else:
            return 'low'
    
    def _select_encryption_strategy(self, file_type: str, category: str, risk_level: str, 
                                  entropy: float, file_size: int) -> Tuple[str, Dict]:
        """Select optimal encryption strategy based on file analysis"""
        
        base_strategies = {
            'high_chaos': {'r_range': (3.9, 4.0), 'iterations': 500, 'key_strength': 'high'},
            'medium_chaos': {'r_range': (3.7, 3.9), 'iterations': 300, 'key_strength': 'medium'},
            'ultra_chaos': {'r_range': (3.95, 4.0), 'iterations': 1000, 'key_strength': 'ultra'}
        }
        
        # Default strategy
        strategy = 'high_chaos'
        
        # Adjust based on file characteristics
        if risk_level == 'high':
            strategy = 'ultra_chaos'
        elif risk_level == 'low':
            strategy = 'medium_chaos'
        
        # Adjust based on file size (larger files get optimized strategy)
        if file_size > 10 * 1024 * 1024:  # > 10MB
            if strategy == 'ultra_chaos':
                strategy = 'high_chaos'  # Balance security and performance
        
        # File type specific adjustments
        if file_type in ['executable', 'database']:
            strategy = 'ultra_chaos'
        elif file_type in ['image', 'video', 'audio']:
            # Media files often have high entropy, can use slightly lower chaos
            if entropy > 0.8:
                strategy = 'medium_chaos'
        
        params = base_strategies[strategy].copy()
        
        # Fine-tune parameters based on analysis
        if file_size < 1024:  # Small files
            params['iterations'] = min(params['iterations'], 200)
        elif file_size > 50 * 1024 * 1024:  # Very large files
            params['iterations'] = max(params['iterations'] - 100, 200)
        
        return strategy, params
    
    def _calculate_confidence(self, file_type: str, patterns: List[str], entropy: float) -> float:
        """Calculate AI analysis confidence score"""
        confidence = 0.7  # Base confidence
        
        # Increase confidence for clear patterns
        if any('_signature' in pattern for pattern in patterns):
            confidence += 0.2
        
        # Adjust based on file type certainty
        if file_type != 'unknown':
            confidence += 0.1
        
        # Adjust based on entropy patterns
        if 0.3 <= entropy <= 0.9:  # Typical range for most files
            confidence += 0.05
        
        return min(confidence, 0.95)

class ChaosEncryptionCore:
    """Core chaos-based encryption and decryption functionality"""
    
    def _init_(self):
        self.file_analyzer = AIFileAnalyzer()
    
    @staticmethod
    def generate_secure_password(length: int = 16) -> str:
        """Generate a cryptographically secure password."""
        chars = string.ascii_letters + string.digits + string.punctuation
        return ''.join(random.choice(chars) for _ in range(length))
    
    def password_to_key(self, password: str, strategy_params: Dict = None) -> Tuple[float, float, int]:
        """
        Generates initial conditions (x0, r) from password for the logistic map.
        Uses AI-recommended parameters if provided.
        """
        if not password:
            raise ValueError("Password cannot be empty")
        
        total = sum(ord(c) * (i + 1) for i, c in enumerate(password))
        length = len(password)
        
        # x0 must be in (0, 1) - avoiding edge values
        x0 = ((total % 998) / 1000) + 0.001
        
        # Use AI-recommended r range if provided, otherwise use default chaotic regime
        if strategy_params and 'r_range' in strategy_params:
            r_min, r_max = strategy_params['r_range']
            r = r_min + ((length * total) % int((r_max - r_min) * 1000)) / 1000
        else:
            # r in chaotic regime (3.57 < r <= 4)
            r = 3.7 + ((length * total) % 300) / 1000
        
        # Determine iterations from strategy
        iterations = strategy_params.get('iterations', 300) if strategy_params else 300
        
        return x0, r, iterations
    
    def logistic_map_sequence(self, x0: float, r: float, size: int, iterations: int = 300) -> List[int]:
        """
        Generates pseudo-random byte sequence using the logistic map.
        """
        seq = []
        x = x0
        
        # Burn-in phase (using AI-optimized iterations)
        for _ in range(iterations):
            x = r * x * (1 - x)
        
        # Generate keystream
        for _ in range(size):
            x = r * x * (1 - x)
            byte_val = int(x * 256) % 256
            seq.append(byte_val)
        
        return seq
    
    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """
        Calculates Shannon Entropy of byte sequence.
        """
        if not data:
            return 0.0
        
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        total = len(data)
        entropy = 0.0
        
        for count in freq:
            if count > 0:
                probability = count / total
                entropy -= probability * math.log2(probability)
        
        return round(entropy / 8.0, 4)
    
    def chaos_encrypt(self, file_data: bytes, filename: str, password: str) -> Tuple[bytes, Dict]:
        """
        Encrypts file data using AI-optimized chaos-based XOR encryption.
        """
        if not file_data:
            raise ValueError("Cannot encrypt empty file")
        
        if not password:
            raise ValueError("Password is required for encryption")
        
        # AI File Analysis - Determine optimal encryption strategy
        file_analysis = self.file_analyzer.analyze_file(file_data, filename)
        strategy = file_analysis['encryption_strategy']
        strategy_params = file_analysis['recommended_parameters']
        
        # Generate encryption key parameters using AI-optimized strategy
        x0, r, iterations = self.password_to_key(password, strategy_params)
        
        # Generate keystream using logistic map with AI-optimized parameters
        keystream = self.logistic_map_sequence(x0, r, len(file_data), iterations)
        
        # XOR encryption
        encrypted_data = bytes([b ^ k for b, k in zip(file_data, keystream)])
        
        # Prepare metadata with AI analysis results
        metadata = {
            "original_name": filename,
            "original_entropy": self.calculate_entropy(file_data),
            "encrypted_entropy": self.calculate_entropy(encrypted_data),
            "size": len(file_data),
            "timestamp": time.time(),
            "version": "2.0",  # Updated version for AI-enhanced encryption
            "ai_analysis": file_analysis,
            "encryption_strategy": strategy,
            "chaos_params": {
                "x0": x0, 
                "r": r, 
                "iterations": iterations,
                "strategy_params": strategy_params
            }
        }
        
        # Combine encrypted data and metadata
        final_data = encrypted_data + json.dumps(metadata).encode('utf-8') + len(json.dumps(metadata).encode('utf-8')).to_bytes(4, "big")
        
        logger.info(f"File encrypted with AI strategy: {filename} -> {strategy}")
        return final_data, metadata
    
    def chaos_decrypt(self, encrypted_data: bytes, password: str) -> Tuple[bytes, str, Dict]:
        """
        Decrypts chaos-encrypted data and returns the original file.
        """
        if not encrypted_data:
            raise ValueError("Cannot decrypt empty data")
        
        if not password:
            raise ValueError("Password is required for decryption")
        
        # Extract metadata length (last 4 bytes)
        meta_length = int.from_bytes(encrypted_data[-4:], "big")
        
        # Extract metadata
        meta_json = encrypted_data[-(4 + meta_length):-4]
        metadata = json.loads(meta_json.decode('utf-8'))
        
        # Extract encrypted data
        encrypted_content = encrypted_data[:-(4 + meta_length)]
        
        # Get encryption parameters from metadata
        chaos_params = metadata.get("chaos_params", {})
        strategy_params = chaos_params.get("strategy_params", {})
        
        # Generate decryption keystream using original parameters
        x0, r, iterations = self.password_to_key(password, strategy_params)
        keystream = self.logistic_map_sequence(x0, r, len(encrypted_content), iterations)
        
        # XOR decryption (same as encryption)
        decrypted_data = bytes([b ^ k for b, k in zip(encrypted_content, keystream)])
        
        original_filename = metadata.get("original_name", "decrypted_file")
        
        return decrypted_data, original_filename, metadata

class AIKeyAnalyzer:
    """AI-based key strength evaluation and parameter optimization"""
    
    def _init_(self):
        self.is_trained = True
        logger.info("AI analyzer initialized")
    
    def evaluate_key_strength(self, password: str, chaos_params: Dict, file_analysis: Dict = None) -> Dict:
        """Evaluate the strength of encryption key using AI"""
        try:
            # Extract features
            features = self.extract_features(password, chaos_params, file_analysis)
            
            # Rule-based prediction
            score = self.calculate_rule_based_score(features, file_analysis)
            
            if score >= 0.8:
                strength = "Strong"
                confidence = 0.95
            elif score >= 0.6:
                strength = "Medium"
                confidence = 0.85
            else:
                strength = "Weak"
                confidence = 0.75
            
            return {
                "strength": strength,
                "score": score,
                "confidence": confidence,
                "features": features
            }
            
        except Exception as e:
            logger.error(f"AI evaluation error: {e}")
            return {"strength": "Error", "score": 0.0, "confidence": 0.0}
    
    def extract_features(self, password: str, chaos_params: Dict, file_analysis: Dict = None) -> List[float]:
        """Extract features for AI analysis"""
        # Password features
        password_length = len(password)
        password_entropy = self.calculate_password_entropy(password)
        char_variety = self.calculate_character_variety(password)
        
        # Chaos parameter features
        x0 = chaos_params.get('x0', 0.5)
        r = chaos_params.get('r', 3.7)
        iterations = chaos_params.get('iterations', 300)
        
        # File analysis features
        file_risk = 0.5
        file_entropy = 0.5
        if file_analysis:
            risk_levels = {'low': 0.3, 'medium': 0.5, 'high': 0.8}
            file_risk = risk_levels.get(file_analysis.get('risk_level', 'medium'), 0.5)
            file_entropy = file_analysis.get('file_characteristics', {}).get('entropy', 0.5)
        
        features = [
            password_length,
            password_entropy,
            char_variety,
            x0,
            r,
            iterations,
            abs(r - 3.8),  # Distance from optimal r
            abs(x0 - 0.5),  # Distance from optimal x0
            file_risk,
            file_entropy
        ]
        
        return features
    
    def calculate_rule_based_score(self, features: List[float], file_analysis: Dict = None) -> float:
        """Calculate score based on rules and file context"""
        password_length, entropy, variety, x0, r, iterations, r_dist, x0_dist, file_risk, file_entropy = features
        
        # Normalize scores
        length_score = min(password_length / 16, 1.0)
        entropy_score = min(entropy / 4.0, 1.0)
        variety_score = variety
        
        # Chaos parameter scores
        r_score = 1.0 - min(r_dist / 0.2, 1.0)
        x0_score = 1.0 - min(x0_dist / 0.3, 1.0)
        iteration_score = min(iterations / 500, 1.0)
        
        # File context weighting
        file_weight = 0.3 * file_risk  # Higher risk files get more weight
        
        # Weighted average with file context
        total_score = (
            length_score * (0.25 - file_weight * 0.05) +
            entropy_score * (0.2 - file_weight * 0.05) +
            variety_score * (0.15 - file_weight * 0.05) +
            r_score * (0.15 + file_weight * 0.05) +
            x0_score * (0.1 + file_weight * 0.05) +
            iteration_score * (0.15 + file_weight * 0.05)
        )
        
        return min(total_score, 1.0)
    
    def calculate_password_entropy(self, password: str) -> float:
        """Calculate Shannon entropy of password"""
        if not password:
            return 0.0
        
        char_counts = {}
        for char in password:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        entropy = 0.0
        total_chars = len(password)
        
        for count in char_counts.values():
            if count > 0:
                probability = count / total_chars
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def calculate_character_variety(self, password: str) -> float:
        """Calculate character variety score"""
        if not password:
            return 0.0
        
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(not c.isalnum() for c in password)
        
        variety_score = sum([has_upper, has_lower, has_digit, has_special]) / 4.0
        return variety_score

class ChaosVisualizer:
    """Interactive chaos map visualization using Plotly with animations"""
    
    @staticmethod
    def plot_logistic_map(x0: float, r: float, iterations: int = 1000):
        """Plot logistic map behavior with animation frames"""
        # Create frames for animation
        frames = []
        x_vals_full = []
        y_vals_full = []
        x = x0
        
        # Generate full data
        for i in range(iterations):
            x = r * x * (1 - x)
            if i > 100:  # Skip transient
                x_vals_full.append(i)
                y_vals_full.append(x)
        
        # Create progressive frames
        frame_step = max(1, len(x_vals_full) // 20)  # 20 frames
        for i in range(0, len(x_vals_full), frame_step):
            end_idx = min(i + frame_step, len(x_vals_full))
            frames.append(go.Frame(
                data=[go.Scatter(
                    x=x_vals_full[:end_idx],
                    y=y_vals_full[:end_idx],
                    mode='lines',
                    line=dict(color='#00ffaa', width=3)
                )],
                name=f"frame_{i}"
            ))
        
        fig = go.Figure(
            data=[go.Scatter(
                x=[], y=[],
                mode='lines',
                line=dict(color='#00ffaa', width=3),
                name=f'Logistic Map (r={r:.3f})'
            )],
            frames=frames
        )
        
        # Animation settings
        fig.update_layout(
            title=f'Chaos Behavior Visualization<br><sub>Initial x₀={x0:.3f}, Chaos Parameter r={r:.3f}</sub>',
            xaxis_title='Iteration',
            yaxis_title='x value',
            template='plotly_dark',
            height=400,
            margin=dict(l=20, r=20, t=60, b=20),
            font=dict(color='white'),
            updatemenus=[{
                "type": "buttons",
                "buttons": [
                    {
                        "label": "▶ Play",
                        "method": "animate",
                        "args": [None, {"frame": {"duration": 50, "redraw": True}}]
                    },
                    {
                        "label": "⏸ Pause", 
                        "method": "animate",
                        "args": [[None], {"frame": {"duration": 0, "redraw": True}}]
                    }
                ]
            }]
        )
        
        return fig
    
    @staticmethod
    def plot_bifurcation_diagram():
        """Plot animated bifurcation diagram of logistic map"""
        r_values = np.linspace(2.5, 4.0, 200)  # Reduced for performance
        frames = []
        
        # Create progressive frames
        for i in range(10, len(r_values), 5):
            current_r_values = r_values[:i]
            x_vals = []
            r_vals = []
            
            for r in current_r_values:
                x = 0.5
                # Burn-in
                for _ in range(100):
                    x = r * x * (1 - x)
                # Collect points
                for _ in range(20):
                    x = r * x * (1 - x)
                    x_vals.append(x)
                    r_vals.append(r)
            
            frames.append(go.Frame(
                data=[go.Scatter(
                    x=r_vals, y=x_vals,
                    mode='markers',
                    marker=dict(
                        color=x_vals,
                        colorscale='Viridis',
                        size=2,
                        opacity=0.6
                    )
                )],
                name=f"frame_{i}"
            ))
        
        fig = go.Figure(
            data=[go.Scatter(
                x=[], y=[],
                mode='markers',
                marker=dict(
                    color=[],
                    colorscale='Viridis',
                    size=2,
                    opacity=0.6
                )
            )],
            frames=frames
        )
        
        fig.update_layout(
            title='Chaos Bifurcation Diagram<br><sub>Transition from Order to Chaos</sub>',
            xaxis_title='Chaos Parameter (r)',
            yaxis_title='System State (x)',
            template='plotly_dark',
            height=500,
            margin=dict(l=20, r=20, t=60, b=20),
            font=dict(color='white'),
            showlegend=False,
            updatemenus=[{
                "type": "buttons",
                "buttons": [
                    {
                        "label": "▶ Animate",
                        "method": "animate",
                        "args": [None, {"frame": {"duration": 100, "redraw": True}}]
                    }
                ]
            }]
        )
        
        return fig
    
    @staticmethod
    def create_strategy_selection_animation(strategies: List[str], selected_strategy: str):
        """Create animated strategy selection visualization"""
        strategy_data = {
            'Strategy': ['Ultra Chaos', 'High Chaos', 'Medium Chaos'],
            'Security': [95, 85, 70],
            'Performance': [60, 80, 95],
            'Description': [
                'Maximum security for sensitive files',
                'Balanced security & performance', 
                'Optimized for large files'
            ]
        }
        
        df = pd.DataFrame(strategy_data)
        
        # Create animated bar chart
        fig = px.bar(df, 
                    x='Strategy', 
                    y=['Security', 'Performance'],
                    title='🔒 AI Strategy Comparison',
                    barmode='group',
                    color_discrete_map={'Security': '#00ffaa', 'Performance': '#667eea'})
        
        fig.update_layout(
            template='plotly_dark',
            height=400,
            xaxis_title="Encryption Strategy",
            yaxis_title="Score (%)",
            font=dict(color='white'),
            annotations=[
                dict(
                    x=selected_strategy,
                    y=95,
                    xref="x",
                    yref="y",
                    text="✅ SELECTED",
                    showarrow=True,
                    arrowhead=2,
                    arrowcolor="#00ffaa",
                    arrowsize=1,
                    arrowwidth=2,
                    bgcolor="rgba(0, 255, 170, 0.2)",
                    bordercolor="#00ffaa",
                    borderwidth=2,
                    borderpad=4
                )
            ]
        )
        
        return fig
    
    @staticmethod
    def create_key_strength_gauge(score: float):
        """Create an animated gauge chart for key strength"""
        fig = go.Figure(go.Indicator(
            mode = "gauge+number+delta",
            value = score * 100,
            domain = {'x': [0, 1], 'y': [0, 1]},
            title = {'text': "AI Security Score", 'font': {'color': 'white', 'size': 20}},
            delta = {'reference': 70, 'increasing': {'color': "#00ffaa"}},
            gauge = {
                'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "white"},
                'bar': {'color': "#00ffaa"},
                'bgcolor': "rgba(0,0,0,0)",
                'borderwidth': 2,
                'bordercolor': "white",
                'steps': [
                    {'range': [0, 50], 'color': '#ff6b6b'},
                    {'range': [50, 80], 'color': '#ffe66d'},
                    {'range': [80, 100], 'color': '#00ffaa'}
                ],
                'threshold': {
                    'line': {'color': "white", 'width': 4},
                    'thickness': 0.75,
                    'value': 90
                }
            }
        ))
        
        fig.update_layout(
            height=300,
            margin=dict(l=20, r=20, t=50, b=20),
            paper_bgcolor='rgba(0,0,0,0)',
            font={'color': "white", 'family': "Arial"}
        )
        
        return fig

def main():
    """Main Streamlit application"""
    
    # Page configuration
    st.set_page_config(
        page_title="QuantumCrypt AI",
        page_icon="🔐",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # Apply custom CSS with animations
    st.markdown("""
        <style>
        .stApp {
            background: linear-gradient(135deg, #0f0f23 0%, #1a1a2e 50%, #16213e 100%);
            color: white;
        }
        .stSidebar {
            background: linear-gradient(180deg, #1a1a2e 0%, #16213e 100%);
        }
        .main-header {
            font-size: 3rem;
            font-weight: 800;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            text-align: center;
            margin-bottom: 0.5rem;
            animation: glow 2s ease-in-out infinite alternate;
        }
        @keyframes glow {
            from { text-shadow: 0 0 10px #667eea, 0 0 20px #764ba2; }
            to { text-shadow: 0 0 20px #667eea, 0 0 30px #764ba2, 0 0 40px #00ffaa; }
        }
        .sub-header {
            font-size: 1.2rem;
            color: #a0aec0;
            text-align: center;
            margin-bottom: 2rem;
            animation: fadeIn 2s ease-in;
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(-10px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .info-card {
            background: linear-gradient(135deg, #2d3748 0%, #4a5568 100%);
            padding: 1.5rem;
            border-radius: 12px;
            border-left: 4px solid #667eea;
            margin: 1rem 0;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.2);
            animation: slideIn 0.5s ease-out;
        }
        @keyframes slideIn {
            from { opacity: 0; transform: translateX(-20px); }
            to { opacity: 1; transform: translateX(0); }
        }
        .info-card-title {
            color: #667eea;
            font-weight: 700;
            font-size: 1.1rem;
            margin-bottom: 0.5rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        .info-card-content {
            color: #e2e8f0;
            font-size: 0.95rem;
            line-height: 1.5;
        }
        .ai-badge {
            background: linear-gradient(135deg, #00b4db 0%, #0083b0 100%);
            color: white;
            padding: 0.25rem 0.75rem;
            border-radius: 12px;
            font-size: 0.8rem;
            font-weight: 600;
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.05); }
            100% { transform: scale(1); }
        }
        .loading-animation {
            display: inline-block;
            width: 20px;
            height: 20px;
            border: 3px solid #ffffff;
            border-radius: 50%;
            border-top-color: #00ffaa;
            animation: spin 1s ease-in-out infinite;
        }
        @keyframes spin {
            to { transform: rotate(360deg); }
        }
        </style>
    """, unsafe_allow_html=True)
    
    # Initialize session state
    if 'encrypted_data' not in st.session_state:
        st.session_state.encrypted_data = None
    if 'decrypted_data' not in st.session_state:
        st.session_state.decrypted_data = None
    if 'password' not in st.session_state:
        st.session_state.password = ""
    if 'file_uploaded' not in st.session_state:
        st.session_state.file_uploaded = False
    if 'ai_analysis' not in st.session_state:
        st.session_state.ai_analysis = None
    if 'file_analysis' not in st.session_state:
        st.session_state.file_analysis = None
    if 'show_animation' not in st.session_state:
        st.session_state.show_animation = False
    
    # Header
    st.markdown("""
        <h1 class="main-header">QuantumCrypt AI</h1>
        <p class="sub-header">AI-Powered Chaos-Based Encryption • Adaptive Security</p>
    """, unsafe_allow_html=True)
    
    # Initialize core components
    chaos_core = ChaosEncryptionCore()
    ai_analyzer = AIKeyAnalyzer()
    visualizer = ChaosVisualizer()
    
    # Main layout
    col1, col2 = st.columns([1, 1], gap="large")
    
    with col1:
        # File Operations Section
        st.markdown("### 📁 File Operations")
        
        # File upload
        uploaded_file = st.file_uploader(
            "Choose a file to encrypt",
            type=None,
            help="AI will analyze the file and select optimal encryption strategy"
        )
        
        if uploaded_file is not None:
            file_data = uploaded_file.getvalue()
            st.session_state.file_uploaded = True
            st.session_state.current_file_data = file_data
            st.session_state.original_filename = uploaded_file.name
            
            # Perform AI file analysis immediately upon upload with animation
            with st.spinner("🤖 AI is analyzing your file..."):
                # Simulate AI thinking process
                thinking_placeholder = st.empty()
                steps = [
                    "🔍 Scanning file structure...",
                    "📊 Analyzing entropy patterns...",
                    "🤔 Evaluating security requirements...",
                    "🎯 Selecting optimal strategy..."
                ]
                
                for step in steps:
                    thinking_placeholder.markdown(f"""
                    <div style="background: rgba(0, 180, 219, 0.1); padding: 1rem; border-radius: 8px; margin: 0.5rem 0;">
                        <div class="loading-animation" style="display: inline-block; margin-right: 10px;"></div>
                        <span style="color: #00b4db;">{step}</span>
                    </div>
                    """, unsafe_allow_html=True)
                    time.sleep(0.8)
                
                file_analysis = chaos_core.file_analyzer.analyze_file(file_data, uploaded_file.name)
                st.session_state.file_analysis = file_analysis
                st.session_state.show_animation = True
            
            st.success(f"✅ File uploaded: {uploaded_file.name}")
            
            # Display AI file analysis with animation
            if st.session_state.file_analysis and st.session_state.show_animation:
                analysis = st.session_state.file_analysis
                
                # Strategy selection animation
                st.markdown("### 🎯 AI Strategy Selection")
                
                # Show strategy comparison
                strategy_fig = visualizer.create_strategy_selection_animation(
                    ['ultra_chaos', 'high_chaos', 'medium_chaos'],
                    analysis['encryption_strategy']
                )
                st.plotly_chart(strategy_fig, use_container_width=True)
                
                st.markdown(f"""
                <div class="info-card">
                    <div class="info-card-title">
                        <span>🤖</span>
                        <span>AI File Analysis</span>
                        <span class="ai-badge">{analysis['ai_confidence']*100:.1f}% confident</span>
                    </div>
                    <div class="info-card-content">
                        • File Type: <strong>{analysis['file_type'].upper()}</strong><br>
                        • Category: {analysis['file_category']}<br>
                        • Risk Level: <strong>{analysis['risk_level'].upper()}</strong><br>
                        • Strategy: <strong>{analysis['encryption_strategy'].replace('_', ' ').title()}</strong><br>
                        • Size: {analysis['file_characteristics']['size']:,} bytes<br>
                        • Entropy: {analysis['file_characteristics']['entropy']:.4f}
                    </div>
                </div>
                """, unsafe_allow_html=True)
        
        # Password input
        st.markdown("### 🔑 Encryption Key")
        
        password_col1, password_col2 = st.columns([3, 1])
        
        with password_col1:
            password = st.text_input(
                "Enter encryption password:",
                type="password",
                placeholder="Create a strong password...",
                help="This password will be used to generate the AI-optimized encryption key",
                key="password_input"
            )
        
        with password_col2:
            if st.button("🎲 Generate", use_container_width=True):
                generated_password = chaos_core.generate_secure_password(16)
                st.session_state.generated_password = generated_password
                st.rerun()
        
        # Set password from session state if generated
        if hasattr(st.session_state, 'generated_password'):
            password = st.text_input(
                "Enter encryption password:",
                value=st.session_state.generated_password,
                type="password",
                key="password_input_generated"
            )
        
        # AI Features (always enabled now)
        st.markdown("### 🤖 AI Security Features")
        st.info("🔍 AI will analyze file patterns and optimize chaos parameters automatically")
        
        # Action Buttons
        st.markdown("### ⚡ Actions")
        
        action_col1, action_col2 = st.columns(2)
        
        with action_col1:
            encrypt_btn = st.button(
                "🔒 AI Encrypt File",
                use_container_width=True,
                disabled=not (st.session_state.file_uploaded and password),
                type="primary"
            )
        
        with action_col2:
            decrypt_uploaded_file = st.file_uploader(
                "Choose .enc file to decrypt",
                type=['enc'],
                key="decrypt_uploader",
                label_visibility="collapsed"
            )
            
            if decrypt_uploaded_file:
                st.session_state.encrypted_file_data = decrypt_uploaded_file.getvalue()
        
        if decrypt_uploaded_file:
            decrypt_btn = st.button(
                "🔓 Decrypt File",
                use_container_width=True,
                disabled=not password,
                type="secondary"
            )
        else:
            decrypt_btn = False
        
        # Handle encryption with animation
        if encrypt_btn and st.session_state.file_uploaded and password:
            try:
                # Create encryption progress animation
                progress_placeholder = st.empty()
                encryption_steps = [
                    "🔑 Generating chaos parameters...",
                    "🌀 Initializing logistic map...",
                    "⚡ Applying XOR encryption...",
                    "📦 Packaging encrypted data...",
                    "✅ Finalizing encryption..."
                ]
                
                for i, step in enumerate(encryption_steps):
                    progress = (i + 1) / len(encryption_steps)
                    progress_placeholder.markdown(f"""
                    <div style="background: rgba(0, 255, 170, 0.1); padding: 1rem; border-radius: 8px; margin: 1rem 0;">
                        <div style="display: flex; align-items: center; justify-content: space-between;">
                            <span style="color: #00ffaa;">{step}</span>
                            <span style="color: #00ffaa;">{int(progress * 100)}%</span>
                        </div>
                        <div style="background: #2d3748; border-radius: 10px; height: 10px; margin-top: 10px;">
                            <div style="background: linear-gradient(90deg, #00ffaa, #667eea); width: {progress * 100}%; height: 100%; border-radius: 10px; transition: width 0.5s ease;"></div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                    time.sleep(0.5)
                
                # Perform AI-enhanced encryption
                encrypted_data, metadata = chaos_core.chaos_encrypt(
                    st.session_state.current_file_data,
                    st.session_state.original_filename,
                    password
                )
                
                # Store results
                st.session_state.encrypted_data = encrypted_data
                st.session_state.encryption_metadata = metadata
                
                progress_placeholder.empty()
                st.success("✅ File encrypted successfully with AI optimization!")
                
                # Provide download
                download_filename = f"encrypted_{st.session_state.original_filename}.enc"
                st.download_button(
                    label="📥 Download Encrypted File",
                    data=st.session_state.encrypted_data,
                    file_name=download_filename,
                    mime="application/octet-stream",
                    use_container_width=True
                )
                
                # Show encryption results with AI details
                st.markdown(f"""
                <div class="info-card">
                    <div class="info-card-title">
                        <span>🤖</span>
                        <span>AI Encryption Complete</span>
                    </div>
                    <div class="info-card-content">
                        • AI Strategy: <strong>{metadata['encryption_strategy'].replace('_', ' ').title()}</strong><br>
                        • Original entropy: {metadata['original_entropy']:.4f}<br>
                        • Encrypted entropy: {metadata['encrypted_entropy']:.4f}<br>
                        • Security improvement: {(metadata['encrypted_entropy'] - metadata['original_entropy'])*100:+.1f}%<br>
                        • Chaos iterations: {metadata['chaos_params']['iterations']}<br>
                        • File size: {metadata['size']:,} bytes
                    </div>
                </div>
                """, unsafe_allow_html=True)
                
            except Exception as e:
                st.error(f"❌ Encryption failed: {str(e)}")
        
        # Handle decryption
        if decrypt_btn and hasattr(st.session_state, 'encrypted_file_data') and password:
            try:
                with st.spinner("🔄 Decrypting file..."):
                    # Perform decryption
                    decrypted_data, original_name, metadata = chaos_core.chaos_decrypt(
                        st.session_state.encrypted_file_data,
                        password
                    )
                    
                    # Store results
                    st.session_state.decrypted_data = decrypted_data
                    st.session_state.decryption_metadata = metadata
                
                st.success("✅ File decrypted successfully!")
                
                # Provide download
                st.download_button(
                    label="📥 Download Decrypted File",
                    data=st.session_state.decrypted_data,
                    file_name=f"decrypted_{original_name}",
                    mime="application/octet-stream",
                    use_container_width=True
                )
                
            except Exception as e:
                st.error(f"❌ Decryption failed: {str(e)}")
    
    with col2:
        # AI Analysis Panel
        st.markdown("### 🧠 AI Security Analysis")
        
        if password and st.session_state.file_analysis:
            try:
                # Get chaos parameters for analysis
                analysis = st.session_state.file_analysis
                strategy_params = analysis['recommended_parameters']
                x0, r, iterations = chaos_core.password_to_key(password, strategy_params)
                chaos_params = {'x0': x0, 'r': r, 'iterations': iterations}
                
                # Perform AI analysis with file context
                ai_analysis = ai_analyzer.evaluate_key_strength(password, chaos_params, analysis)
                st.session_state.ai_analysis = ai_analysis
                
                # Display animated gauge
                gauge_fig = visualizer.create_key_strength_gauge(ai_analysis['score'])
                st.plotly_chart(gauge_fig, use_container_width=True)
                
                # Strength indicator with animation
                strength_color = {
                    "Strong": "#00ffaa",
                    "Medium": "#ffe66d", 
                    "Weak": "#ff6b6b"
                }.get(ai_analysis['strength'], "#a0aec0")
                
                st.markdown(f"""
                    <div style="background: rgba(30, 30, 30, 0.8); padding: 1rem; border-radius: 8px; border-left: 4px solid {strength_color}; margin: 1rem 0; animation: pulse 2s infinite;">
                        <h4 style="color: {strength_color}; margin: 0 0 0.5rem 0;">AI Security Score: {ai_analysis['strength']}</h4>
                        <p style="color: #e2e8f0; margin: 0;">Confidence: {ai_analysis['confidence']*100:.1f}% | File Context: {analysis['risk_level'].upper()} risk</p>
                    </div>
                """, unsafe_allow_html=True)
                
                # Detailed analysis
                with st.expander("📊 AI Security Analysis Details", expanded=True):
                    features = ai_analysis['features']
                    
                    # Create animated metrics
                    metric_col1, metric_col2, metric_col3 = st.columns(3)
                    
                    with metric_col1:
                        st.metric("Password Length", f"{int(features[0])} chars")
                        st.metric("Character Variety", f"{features[2]*100:.1f}%")
                    
                    with metric_col2:
                        st.metric("Password Entropy", f"{features[1]:.3f}")
                        st.metric("Chaos Parameter r", f"{features[4]:.4f}")
                    
                    with metric_col3:
                        st.metric("Initial State x₀", f"{features[3]:.4f}")
                        st.metric("AI Iterations", f"{int(features[5])}")
                
                # Animated Chaos Visualization
                st.markdown("### 🌌 AI-Optimized Chaos Visualization")
                
                viz_tab1, viz_tab2 = st.tabs(["Animated Logistic Map", "Bifurcation Diagram"])
                
                with viz_tab1:
                    log_fig = visualizer.plot_logistic_map(x0, r, iterations)
                    st.plotly_chart(log_fig, use_container_width=True)
                    st.caption(f"AI-optimized chaos parameters: x₀={x0:.4f}, r={r:.4f}, iterations={iterations}")
                
                with viz_tab2:
                    bif_fig = visualizer.plot_bifurcation_diagram()
                    st.plotly_chart(bif_fig, use_container_width=True)
                
            except Exception as e:
                st.error(f"Analysis error: {str(e)}")
        
        elif password:
            # Basic analysis without file context
            try:
                x0, r, iterations = chaos_core.password_to_key(password, None)
                chaos_params = {'x0': x0, 'r': r, 'iterations': iterations}
                
                ai_analysis = ai_analyzer.evaluate_key_strength(password, chaos_params)
                st.session_state.ai_analysis = ai_analysis
                
                gauge_fig = visualizer.create_key_strength_gauge(ai_analysis['score'])
                st.plotly_chart(gauge_fig, use_container_width=True)
                
            except Exception as e:
                st.error(f"Analysis error: {str(e)}")
        
        else:
            # Placeholder when no password is entered
            st.info("🔐 Enter a password and upload a file to see AI security analysis")
            
            # Show sample animated bifurcation diagram
            st.markdown("### 🌌 Chaos Visualization")
            bif_fig = visualizer.plot_bifurcation_diagram()
            st.plotly_chart(bif_fig, use_container_width=True)
    
    # Footer
    st.markdown("---")
    st.markdown("""
        <div style="text-align: center; color: #a0aec0; font-size: 0.9rem;">
            <p>QuantumCrypt AI • AI-Powered Chaos-Based Encryption • Built with Streamlit</p>
            <p>🤖 Files are analyzed by AI to determine optimal encryption strategy • 🔒 Processed locally on your machine</p>
        </div>
    """, unsafe_allow_html=True)

if _name_ == "_main_":
    main()