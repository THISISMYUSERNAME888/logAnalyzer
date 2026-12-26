import streamlit as st
from src.log_analyzer import analyze_logs

st.title("Cybersecurity Login Log Analyzer")
st.write("Upload a login log file to analyze suspicious activity.")

uploaded_file = st.file_uploader("Choose a login log CSV file", type = ['csv'])

if uploaded_file is not None:
    try:
        threshold = st.number_input("Suspicious threshold", min_value=1, value=3, step=1)
        result = analyze_logs(uploaded_file, threshold)
    except ValueError as err:
        st.error(f"Error analyzing logs: {err}")
        st.stop()

    st.header("Security Report")
    st.subheader("Failed logins by IP")
    sorted_attempts = dict(
    sorted(
        result["failed_attempts_by_ip"].items(),
        key=lambda item: item[1],
        reverse=True
    )
    )
    st.bar_chart(sorted_attempts, horizontal = True, sort = False)
    st.metric("Successful Logins", result["successful_logins"])
    st.metric("Failed Logins", result["failed_logins"])

    if result["suspicious_ips"]:
        st.warning(result["status"])
    else:
        st.success(result["status"])

    st.subheader("Security Analysis and Recommendations")
    st.write(result["explanation"])
    for recommendation in result["recommendations"]:
        st.write("- " + recommendation)

    if result["suspicious_ips"]:
        st.subheader("Suspicious IP Addresses")
        for item in result["suspicious_ips"]:
            st.write("IP Address:", item["ip"])
            st.write("Failed Attempts:", item["failed_attempts"])
