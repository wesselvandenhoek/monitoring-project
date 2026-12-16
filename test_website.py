from playwright.sync_api import Page, expect

BASE_URL = "http://127.0.0.1:5000"


def test_monitoring_flow(page: Page):
    page.goto(BASE_URL)
    expect(page).to_have_url(f"{BASE_URL}/login")

    page.fill('input[name="username"]', "admin")
    page.fill('input[name="password"]', "foutwachtwoord")
    page.click('button[type="submit"]')
    expect(page.locator(".error")).to_contain_text("Ongeldige gebruikersnaam of wachtwoord!")

    page.fill('input[name="username"]', "admin")
    page.fill('input[name="password"]', "welkom")
    page.click('button[type="submit"]')

    expect(page).to_have_url(f"{BASE_URL}/")
    expect(page.locator("h1")).to_contain_text("Ingelogd als: admin")

    if page.locator(".grafiek-box img").count() > 0:
        expect(page.locator(".grafiek-box img").first).to_be_visible()

    page.click(".logout-btn")
    expect(page).to_have_url(f"{BASE_URL}/login")
