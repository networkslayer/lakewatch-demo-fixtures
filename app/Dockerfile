# Digests read from the official registry on 2026-12-08; multiarch image indexes.
FROM maven:3.9.9-eclipse-temurin-17@sha256:f58d59b6273e785ac0a4477f6e9b5ba1d7731c75b906c0f7b34076f1851318cc AS build
WORKDIR /build
ENV MAVEN_OPTS="-Xmx768m"
COPY pom.xml BuildGuard.java minimum-runtime-log4j.version ./
# Fail before Maven resolves dependencies if this is the inert vulnerable baseline.
RUN java BuildGuard.java pom.xml minimum-runtime-log4j.version
COPY src ./src
RUN mvn --batch-mode --no-transfer-progress package dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=target/lib

FROM eclipse-temurin:17-jre-jammy@sha256:fd8fcfc0a08450cb9989b780d5c2d4e62d10d94bb7a0624e41d5431dc09fbaf9
WORKDIR /app
COPY --from=build /build/target/document-preview.jar /app/document-preview.jar
# Included for actual artifact scanning; the application only runs its JDK-only JAR.
COPY --from=build /build/target/lib /app/lib
COPY synthetic-documents /data/documents
USER 10001:10001
ENV APP_PORT=8080 DOCUMENT_ROOT=/data/documents
EXPOSE 8080
ENTRYPOINT ["java", "--add-modules", "jdk.httpserver", "-jar", "/app/document-preview.jar"]
