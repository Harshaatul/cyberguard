"""
The deep-learning models (report section 3.2.4), built with TensorFlow / Keras.

1. Autoencoder (anomaly detection)
   A small network that squeezes the 19 features through a 6-number "bottleneck" and tries to
   rebuild them. It is trained ONLY on normal traffic, so it learns what normal looks like.
   Reconstruction error = how badly it rebuilds a request. Normal requests rebuild well; unusual
   ones do not. The threshold tau is the 99.5th percentile of the error on held-out normal rows:
   above tau = anomaly. Report section 4.2: A(X) > tau.

2. LSTM (sequence model)
   Reads the request text one character at a time, forwards and backwards (bidirectional), and
   remembers patterns such as  ' OR 1=1--  or  <script>. Its summary is joined with the
   behaviour numbers (rates, failed logins, site load) before the final decision.

3. Transformer (attention model)
   Reads the same characters, but every character can "look at" every other character at once
   (self-attention), which suits patterns spread across a string, like  <img src=x onerror=...>.
   Joined with the behaviour numbers the same way.

Inputs
   text:      the payload as UTF-8 bytes, first MAX_LEN bytes, each byte -> number 1..256, 0 = padding
   behaviour: the 8 behaviour features, log1p then standardised with the TRAINING mean and std
   features:  for the autoencoder, all 19 features, log1p then standardised on NORMAL training rows

TensorFlow is imported inside the functions, so the website starts quickly and still works
before the AI packages are installed.
"""

import numpy as np

from app.ml.features import FEATURES

MAX_LEN = 160
VOCAB = 257
BEHAVIOUR = [f for f in FEATURES if f.startswith(("src_", "tgt_"))]
SEED = 42


# ----------------------------------------------------------------------------- inputs

def encode_text(payloads: list[str]) -> np.ndarray:
    out = np.zeros((len(payloads), MAX_LEN), dtype=np.int32)
    for i, payload in enumerate(payloads):
        data = (payload or "").encode("utf-8", errors="replace")[:MAX_LEN]
        out[i, :len(data)] = np.frombuffer(data, dtype=np.uint8).astype(np.int32) + 1
    return out


class Scaler:
    """log1p, then (x - mean) / std. Fitted once on training data and saved with the model."""

    def __init__(self, mean: np.ndarray, std: np.ndarray) -> None:
        self.mean, self.std = mean, std

    @classmethod
    def fit(cls, X: np.ndarray) -> "Scaler":
        logged = np.log1p(np.maximum(X, 0))
        std = logged.std(axis=0)
        return cls(logged.mean(axis=0), np.where(std < 1e-6, 1.0, std))

    def transform(self, X: np.ndarray) -> np.ndarray:
        return ((np.log1p(np.maximum(X, 0)) - self.mean) / self.std).astype(np.float32)

    def to_dict(self) -> dict:
        return {"mean": self.mean.tolist(), "std": self.std.tolist()}

    @classmethod
    def from_dict(cls, data: dict) -> "Scaler":
        return cls(np.array(data["mean"]), np.array(data["std"]))


def behaviour_matrix(X: np.ndarray) -> np.ndarray:
    return X[:, [FEATURES.index(f) for f in BEHAVIOUR]]


# ----------------------------------------------------------------------------- models

def _keras():
    import keras
    return keras


_LAYERS: tuple = ()


def _register_layers():
    """Define (once) the two custom layers, registered so saved models can be loaded again."""
    global _LAYERS
    if _LAYERS:
        return _LAYERS
    keras = _keras()

    @keras.saving.register_keras_serializable(package="cyberguard")
    class PositionEmbedding(keras.layers.Layer):
        """Adds a learned "position number" to each character, so attention knows the order."""

        def __init__(self, length: int, dim: int, **kwargs):
            super().__init__(**kwargs)
            self.length, self.dim = length, dim
            self.positions = keras.layers.Embedding(length, dim)

        def call(self, x):
            positions = keras.ops.arange(0, self.length)
            return x + self.positions(positions)

        def get_config(self):
            return {**super().get_config(), "length": self.length, "dim": self.dim}

    @keras.saving.register_keras_serializable(package="cyberguard")
    class TransformerBlock(keras.layers.Layer):
        """Self-attention + a small feed-forward network, each with a shortcut and normalisation."""

        def __init__(self, dim: int, heads: int, ff: int, rate: float = 0.1, **kwargs):
            super().__init__(**kwargs)
            self.dim, self.heads, self.ff, self.rate = dim, heads, ff, rate
            self.attention = keras.layers.MultiHeadAttention(num_heads=heads, key_dim=dim // heads)
            self.dense1 = keras.layers.Dense(ff, activation="relu")
            self.dense2 = keras.layers.Dense(dim)
            self.norm1 = keras.layers.LayerNormalization(epsilon=1e-6)
            self.norm2 = keras.layers.LayerNormalization(epsilon=1e-6)
            self.drop1 = keras.layers.Dropout(rate)
            self.drop2 = keras.layers.Dropout(rate)

        def call(self, x, training=False):
            attended = self.drop1(self.attention(x, x), training=training)
            x = self.norm1(x + attended)
            return self.norm2(x + self.drop2(self.dense2(self.dense1(x)), training=training))

        def get_config(self):
            return {**super().get_config(), "dim": self.dim, "heads": self.heads, "ff": self.ff, "rate": self.rate}

    _LAYERS = (PositionEmbedding, TransformerBlock)
    return _LAYERS


def build_sequence_model(kind: str, n_classes: int):
    """kind = 'lstm' or 'transformer'. Two inputs (text, behaviour) -> class probabilities."""
    keras = _keras()
    PositionEmbedding, TransformerBlock = _register_layers()
    text = keras.Input(shape=(MAX_LEN,), dtype="int32", name="text")
    behaviour = keras.Input(shape=(len(BEHAVIOUR),), dtype="float32", name="behaviour")
    if kind == "lstm":
        x = keras.layers.Embedding(VOCAB, 32)(text)  # padding is byte 0; the LSTM learns to ignore it
        x = keras.layers.Bidirectional(keras.layers.LSTM(48))(x)
    else:
        x = keras.layers.Embedding(VOCAB, 32)(text)
        x = PositionEmbedding(MAX_LEN, 32)(x)
        x = TransformerBlock(32, heads=4, ff=64)(x)
        x = keras.layers.GlobalAveragePooling1D()(x)
    b = keras.layers.Dense(16, activation="relu")(behaviour)
    x = keras.layers.Concatenate()([x, b])
    x = keras.layers.Dense(64, activation="relu")(x)
    x = keras.layers.Dropout(0.2)(x)
    out = keras.layers.Dense(n_classes, activation="softmax")(x)
    model = keras.Model([text, behaviour], out, name=f"cyberguard_{kind}")
    model.compile(optimizer=keras.optimizers.Adam(1e-3), loss="sparse_categorical_crossentropy",
                  metrics=["accuracy"])
    return model


def build_autoencoder(n_features: int):
    keras = _keras()
    inputs = keras.Input(shape=(n_features,), name="features")
    x = keras.layers.Dense(16, activation="relu")(inputs)
    code = keras.layers.Dense(6, activation="relu", name="bottleneck")(x)
    x = keras.layers.Dense(16, activation="relu")(code)
    out = keras.layers.Dense(n_features, activation="linear")(x)
    model = keras.Model(inputs, out, name="cyberguard_autoencoder")
    model.compile(optimizer=keras.optimizers.Adam(1e-3), loss="mse")
    return model


def fit_sequence_model(kind: str, text_tr, beh_tr, y_tr, text_val, beh_val, y_val,
                       sample_weight, n_classes: int, log=print):
    keras = _keras()
    keras.utils.set_random_seed(SEED)
    model = build_sequence_model(kind, n_classes)
    stop = keras.callbacks.EarlyStopping(monitor="val_loss", patience=2, restore_best_weights=True)
    history = model.fit({"text": text_tr, "behaviour": beh_tr}, y_tr, sample_weight=sample_weight,
                        validation_data=({"text": text_val, "behaviour": beh_val}, y_val),
                        epochs=15, batch_size=64, callbacks=[stop], verbose=0)
    epochs = len(history.history["loss"])
    log(f"  {kind}: {epochs} epochs, best validation loss {min(history.history['val_loss']):.4f}")
    return model, {"epochs": epochs, "best_val_loss": round(float(min(history.history["val_loss"])), 4),
                   "parameters": int(model.count_params())}


def fit_autoencoder(X_normal_tr: np.ndarray, X_normal_val: np.ndarray, log=print, percentile: float = 99.5):
    """Train on normal rows only. tau = `percentile` of the error on held-out normal rows, so about
    (100 - percentile)% of normal traffic is flagged: the false-alarm budget."""
    keras = _keras()
    keras.utils.set_random_seed(SEED)
    model = build_autoencoder(X_normal_tr.shape[1])
    stop = keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True)
    history = model.fit(X_normal_tr, X_normal_tr, validation_data=(X_normal_val, X_normal_val),
                        epochs=60, batch_size=64, callbacks=[stop], verbose=0)
    errors = reconstruction_error(model, X_normal_val)
    tau = float(np.percentile(errors, percentile))
    log(f"  autoencoder: {len(history.history['loss'])} epochs, threshold tau = {tau:.4f}")
    return model, {"epochs": len(history.history["loss"]), "tau": round(tau, 6),
                   "parameters": int(model.count_params()), "tau_percentile": percentile}


def predict_proba(model, text: np.ndarray, behaviour: np.ndarray) -> np.ndarray:
    """Probabilities for many rows. Calls the model directly (faster than model.predict for small batches)."""
    out = []
    for start in range(0, len(text), 512):
        out.append(np.asarray(model({"text": text[start:start + 512], "behaviour": behaviour[start:start + 512]},
                                    training=False)))
    return np.concatenate(out) if out else np.zeros((0, 0))


def reconstruction_error(model, X: np.ndarray) -> np.ndarray:
    rebuilt = np.asarray(model(X, training=False)) if len(X) <= 4096 else model.predict(X, verbose=0)
    return np.mean((rebuilt - X) ** 2, axis=1)


def load_model(path):
    _register_layers()
    return _keras().models.load_model(path)
