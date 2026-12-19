library(shiny)
library(tidyverse)

# small files we saved from our qmd
trends  <- read_csv("data/trends_severity.csv")
keyword <- read_csv("data/keyword_monthly.csv")
totals  <- read_csv("data/nvd_monthly.csv")

ui <- fluidPage(
  titlePanel("AI Security Vulnerabilities"),
  tabsetPanel(
    
    # ---- Tab 1: Trends ----
    tabPanel("Trends",
             sidebarLayout(
               sidebarPanel(
                 sliderInput("years", "Year range",
                             min = 2023, max = 2026, value = c(2023, 2026), sep = ""),
                 checkboxGroupInput("severity", "Severity",
                                    choices  = c("critical", "high", "medium", "low", "info"),
                                    selected = c("critical", "high", "medium", "low", "info")),
                 radioButtons("measure", "Show",
                              choices = c("Count" = "count", "Share of all CVEs" = "share"))
               ),
               mainPanel(
                 plotOutput("trend_plot", height = "500px"),
                 p("The severity filter only changes the AI Sec Watch line.
             The keyword search uses NVD descriptions, which don't have our severity labels.")
               )
             )
    )
    
    # Tab 2 and Tab 3 go here later
  )
)

server <- function(input, output) {
  
  output$trend_plot <- renderPlot({
    validate(need(length(input$severity) > 0, "Pick at least one severity."))
    
    # AI Sec Watch CVEs per month, only the severities the user picked
    ai_month <- trends |>
      filter(severity %in% input$severity) |>
      group_by(month) |>
      summarize(ai_cves = sum(ai_cves))
    
    plot_data <- totals |>
      left_join(ai_month, by = "month") |>
      left_join(keyword, by = "month") |>
      mutate(ai_cves = replace_na(ai_cves, 0)) |>
      filter(year(month) >= input$years[1], year(month) <= input$years[2])
    
    # turn counts into shares if the user picked "share"
    if (input$measure == "share") {
      plot_data <- plot_data |>
        mutate(ai_cves    = ai_cves / total_cves,
               keyword_ai = keyword_ai / total_cves)
    }
    
    p <- plot_data |>
      select(month, `AI Sec Watch` = ai_cves, `Keyword search` = keyword_ai) |>
      pivot_longer(-month, names_to = "method", values_to = "value") |>
      ggplot(aes(x = month, y = value, color = method)) +
      geom_line(linewidth = 1) +
      theme_minimal(base_size = 15) +
      labs(x = NULL, color = NULL,
           title = "AI-related vulnerabilities per month")
    
    # dashed line when AI Sec Watch started collecting
    # (only if 2026 is in the year range, so the plot doesn't stretch)
    if (input$years[2] >= 2026) {
      p <- p +
        geom_vline(xintercept = as.Date("2026-02-01"),
                   linetype = "dashed", color = "gray50") +
        annotate("text", x = as.Date("2026-02-01"), y = Inf,
                 vjust = 1.5, hjust = 1.05,
                 label = "AI Sec Watch starts collecting", color = "gray40")
    }
    
    if (input$measure == "share") {
      p + scale_y_continuous(labels = scales::percent) + labs(y = "Share of all CVEs")
    } else {
      p + labs(y = "Number of CVEs")
    }
  })
}

shinyApp(ui, server)