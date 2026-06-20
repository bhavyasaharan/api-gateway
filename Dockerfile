# Base Java Image
FROM eclipse-temurin:21-jre

# Working directory inside container
WORKDIR /app

# Copy jar from target folder
COPY target/api-gateway-0.0.1-SNAPSHOT.jar app.jar

# Expose application port
EXPOSE 9007

# Run application
ENTRYPOINT ["java","-jar","app.jar"]

