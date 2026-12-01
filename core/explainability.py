import numpy as np
import shap


def explain_prediction(classifier, features):

    # Chuẩn bị dữ liệu đúng schema của model
    X = classifier.prepare_input(features)

    # TreeExplainer hỗ trợ các model dạng cây
    explainer = shap.TreeExplainer(
        classifier.model
    )

    shap_values = explainer.shap_values(X)

    malware_index = list(
        classifier.model.classes_
    ).index(1)

    # Xử lý khác biệt giữa các phiên bản SHAP
    if isinstance(shap_values, list):

        values = shap_values[malware_index][0]

    else:

        values = np.asarray(shap_values)

        if values.ndim == 3:
            values = values[0, :, malware_index]

        elif values.ndim == 2:
            values = values[0]

        else:
            raise ValueError("Unsupported SHAP output")

    if len(values) != len(classifier.feature_names):
        raise ValueError("SHAP feature mismatch")

    contributions = []

    for name, value in zip(
        classifier.feature_names,
        values
    ):

        contributions.append({
            "feature": name,
            "value": float(features[name]),
            "contribution": float(value)
        })

    # Sắp xếp theo mức độ ảnh hưởng tuyệt đối
    contributions.sort(
        key=lambda item: abs(item["contribution"]),
        reverse=True
    )

    return contributions[:5]