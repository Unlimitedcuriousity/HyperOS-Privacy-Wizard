package io.github.hyperos.privacywizard

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.hyperos.privacywizard.ui.WizardScreen
import io.github.hyperos.privacywizard.ui.WizardTheme
import io.github.hyperos.privacywizard.ui.WizardViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            WizardTheme {
                val vm: WizardViewModel = viewModel()
                WizardScreen(viewModel = vm)
            }
        }
    }
}
