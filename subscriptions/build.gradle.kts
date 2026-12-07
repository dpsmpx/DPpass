// Подписки как версионированные объекты: загрузка, целостность,
// разбор, нормализация, фильтрация серверов.
plugins {
    id("dppass.kotlin-library")
}

dependencies {
    api(project(":config"))
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.snakeyaml)
}

dependencies {
    testImplementation(libs.kotlinx.coroutines.core)
}
