package com.dpsmpx.dppass.app.device

/** Тест на телефоне (D-75): имя и что делать. Провал — исключение с причиной для человека. */
class DeviceCase(val name: String, val run: (Device) -> Unit)

/** Набор тестов одной темы. */
interface DeviceSuite {
    val name: String
    val cases: List<DeviceCase>
}

/**
 * Все наборы — явным списком, без поиска классов по dex: что запускается,
 * видно здесь. Набор, которого нет в списке, — ошибка `check_device_tests.py`.
 */
object DeviceTests {
    val ALL: List<DeviceSuite> = listOf(LaunchTests, AccessibilityTests, NavigationTests, PortableArchiveDeviceTests, RootHotspotDeviceTests)

    /** ROOT hotspot cases require real Wi-Fi, native descriptors and an explicit device selection. */
    val AUTOMATIC: List<DeviceSuite> = ALL.filter { it !== RootHotspotDeviceTests }

    fun select(filter: List<String>): List<Pair<String, DeviceCase>> = ALL.flatMap { suite ->
        suite.cases.map { suite.name to it }
    }.filter { (suite, case) ->
        if (suite == RootHotspotDeviceTests.name) {
            filter.contains("$suite.${case.name}")
        } else {
            filter.isEmpty() || filter.any { "$suite.${case.name}".contains(it) }
        }
    }
}

/** Условие теста; не выполнено — провал с [message]. */
fun expect(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}
