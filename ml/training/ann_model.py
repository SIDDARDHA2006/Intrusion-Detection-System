"""
NetSentinel Artificial Neural Network (ANN) Architecture using TensorFlow & Keras.
"""

from __future__ import annotations

from typing import Any

import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers


def build_ann_model(
    input_dim: int,
    num_classes: int,
    learning_rate: float = 1e-3,
    dropout_l1: float = 0.30,
    dropout_l2: float = 0.20,
) -> keras.Model:
    """
    Build the NetSentinel feedforward Artificial Neural Network:
      - Input Layer: preprocessed network flow features
      - Hidden Layer 1: Dense(128, relu) -> BatchNormalization -> Dropout(0.30)
      - Hidden Layer 2: Dense(64, relu) -> Dropout(0.20)
      - Hidden Layer 3: Dense(32, relu)
      - Output Layer: sigmoid (binary) or softmax (multiclass)
    """
    inputs = keras.Input(shape=(input_dim,), name="traffic_features")

    x = layers.Dense(128, activation="relu", name="dense_128")(inputs)
    x = layers.BatchNormalization(name="batch_norm_1")(x)
    x = layers.Dropout(dropout_l1, name="dropout_1")(x)

    x = layers.Dense(64, activation="relu", name="dense_64")(x)
    x = layers.Dropout(dropout_l2, name="dropout_2")(x)

    x = layers.Dense(32, activation="relu", name="dense_32")(x)

    if num_classes <= 2:
        outputs = layers.Dense(1, activation="sigmoid", name="output_sigmoid")(x)
        loss = "binary_crossentropy"
    else:
        outputs = layers.Dense(num_classes, activation="softmax", name="output_softmax")(x)
        loss = "sparse_categorical_crossentropy"

    model = keras.Model(inputs=inputs, outputs=outputs, name="NetSentinel_ANN")
    optimizer = keras.optimizers.Adam(learning_rate=learning_rate)
    model.compile(
        optimizer=optimizer,
        loss=loss,
        metrics=["accuracy"],
    )
    return model


def get_training_callbacks(
    patience_es: int = 6,
    patience_lr: int = 3,
    min_lr: float = 1e-6,
) -> list[keras.callbacks.Callback]:
    """Return EarlyStopping and ReduceLROnPlateau callbacks monitoring validation loss."""
    return [
        keras.callbacks.EarlyStopping(
            monitor="val_loss",
            patience=patience_es,
            restore_best_weights=True,
            verbose=1,
        ),
        keras.callbacks.ReduceLROnPlateau(
            monitor="val_loss",
            factor=0.5,
            patience=patience_lr,
            min_lr=min_lr,
            verbose=1,
        ),
    ]


def describe_ann_architecture(model: keras.Model) -> list[dict[str, Any]]:
    """Serialize layer-by-layer architecture summary for API & frontend display."""
    layers_info: list[dict[str, Any]] = []
    for layer in model.layers:
        cfg = layer.get_config()
        output_shape = getattr(layer, "output_shape", None)
        if output_shape is None and hasattr(layer, "output"):
            output_shape = tuple(layer.output.shape)
        layers_info.append(
            {
                "name": layer.name,
                "type": layer.__class__.__name__,
                "units": cfg.get("units"),
                "activation": cfg.get("activation"),
                "rate": cfg.get("rate"),
                "output_shape": str(output_shape),
                "params": int(layer.count_params()),
            }
        )
    return layers_info
