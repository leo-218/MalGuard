import numpy as np

def explain_prediction(classifier, features):
    # SHAP is optional until an explanation is requested.
    import shap
    X = classifier.prepare_input(features)
    explainer = shap.TreeExplainer(classifier.model, model_output="raw")
    values = np.asarray(explainer.shap_values(X))
    if values.shape != X.shape or not np.isfinite(values).all():
        raise ValueError("Unsupported SHAP output")
    values = values[0]
    top = np.argsort(np.abs(values))[::-1][:10]
    return [{
        "index": int(i), "feature": classifier.feature_names[i],
        "value": float(X[0, i]), "contribution": float(values[i]),
        "direction": "increases_ml_score" if values[i] > 0 else "decreases_ml_score",
    } for i in top]
